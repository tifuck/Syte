# Isolated desktop UI checks

Not a native build, installed-window test or live agent. Run from the worktree
root with a POSIX shell and OpenSSL. Write the document into a private temporary
directory outside the repository. Do not ship either output.

```sh
out=$(mktemp -d)
sh tests/desktop-ui/assemble.sh > "$out/console.html"
sh tests/desktop-ui/assemble.sh --fixture > "$out/fixture.html"
```

Open the files locally in an isolated browser, without a server. The first
uses only the [product assets](../../crates/desktop/ui/README.md) and should
report a missing bridge outside the client. The second explicitly adds a
synthetic bridge, a fixed snapshot clock and the visible **Fixture** label.
Use UTC and a fixed browser locale for reproducible timestamps. There is no
fixture switch in the native client. These are manual checks, not part of
the Rust workspace tests or the CI guest run. Process fixtures follow the
CLI snapshot. Use `?case=seeding` or `?case=unsupported` for startup and CLI
compatibility checks. Settings and the sidebar should show effective `audit`
and configured `protect`. With `?case=config-denied` or `?case=config-stale`,
expect Access denied or Stale snapshot, no current mode and usable
preferences. A denied config read allows alert history after a same-run
status check. A stale config must not advance the alert cursor. For paginated
data, use the [Rules and Settings supplement](rules-settings/README.md).

Use the matching supplement, not the shared document alone, for
[protection checks and scrolling](overview/README.md),
[DNS and TCP coverage](observations/README.md#monitor-coverage),
[traffic and network investigations](observations/README.md#traffic--history) and
[alert delivery and exact IDs](alerts/README.md#alert-delivery-and-exact-ids).
These exercise synthetic replies, not an installed service or desktop.

## Agent health and startup probes

Use the shared fixture without a supplement. Check Overview, the This device
menu and Settings at 1280×800, 900×600 and 450×300. Refresh each case. The
fixture supplies the native bridge's `health_problems`; Rust tests cover its
derivation, not the browser.

- Default: `Agent health: ok` despite `bpf.lsm` being unavailable. Expand
  Startup capabilities in This device, then compare Settings. Only `kernel.btf`
  is required. The unavailable probe has a reason. Check the same rows in
  Overview with `empty` or `alerts-denied`.
- `degraded`: Connected, but `Agent health: degraded`. Check both reasons in
  order: `process.exec not covered (sensor.process.attached 0)` and
  `required capability kernel.btf unavailable`. The required probe shows
  `no /sys/kernel/btf/vmlinux`.
- `legacy`: no probe flags or details. Missing store and exec counters show
  `not reported` reasons. `no-health`: no bridge verdict, not `ok`.
- `long`: markup stays literal, controls are escaped, truncated text wraps
  and `hex: fffe … (truncated)` stays visible. `truncated`: all 256 pipeline counters fit
  the read limit and truncated probe lists are marked.
- `config-stale`: no health or startup probes on the stale Settings view.
  `config-denied`: status remains readable without config or probe rows there.

## Adaptive list checks

Use the populated fixture with its screen supplement. Choose Alerts with
`?case=paged`, Processes List with `hive`, Network and Files with `obs-full`,
Respond lists with the default records supplement and Rules with the default
rules supplement. After the first rows appear, run `await window.checkPagination()`
on each list. It checks the row bounds and footer. Only lists with more than
one local page exercise jumps, Page Up/Down and focus return. Repeat at
1280×800, 900×600 and 450×300.

With a row focused on page two, shrink and grow the window. Verify the same
record stays visible, no duplicate or missing results on neighboring pages,
no new bridge read for local page turns, and reachable navigation even with a
notice. Open details, use Escape to return, filter to no matches and reset.
Check Older/Newest batches separately from the local page indicator.

## Capture plan (not results)

At 1280×800 and 900×600, then at enlarged text/zoom (including 200%), compare
against all three [design references](../../docs/design/DESKTOP-APP.md).
Record build, browser, locale, viewport, scale, reduced-motion setting, case,
route, overlay and filename. Keep captures outside the tree and mark missing
screen modules unverified. Check the console for CSP errors, no network traffic,
text wrapping, contrast, no horizontal page overflow, and vertical scroll reach.

Append `?case=NAME` to `fixture.html`:

- `populated` (default): exercise every navigation item, host details, mode
  definitions and bell. Check loaded/open counts: last hour 1/1, last 24 hours
  3/2, last 7 days 4/2, all loaded 5/3. Unknown state must not count as open.
  Start on **Last 24 hours**. Select a bell entry and check the matching
  alert detail. Refresh the route. The bell is not the session tray.
- `activity` and `activity-mixed`: run the [first-seen checks](alerts/README.md#first-seen-activity-regression).
  In `activity`, open Ctrl+K. No first-seen rows should appear until you type.
  Search for `LNX-EXEC-0009`, select a result and return to Activity. Verify
  the bell still shows no open alerts.
- `long`: confirm literal angle brackets, Unicode, truncation and wrapping.
  `empty`: successful empty lists, not failed reads. `partial` and `truncated`:
  verify coverage notices for a full alert page and truncated status respectively.
- `paged`: use **Load newer alerts** twice. Expect 100, then 200, then 199
  open alerts. There are 205 unique IDs plus a later acknowledgement of 95.
  Look for the history truncation notice; the Alerts list retains 200 distinct IDs,
  with Updated finding first and no old copy of 95. The first open row in
  the bell is record 205, not a count of 205. Choose **All loaded** and
  search with Ctrl+K for `Review record 1`. Check that no result has that
  exact title, even though longer titles match. Now enter the full ID
  `0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0/1` in Ctrl+K. **Open stored alert
  by ID** should find that record outside the loaded list, without restoring
  it to the list. Refresh again: no changes must not reset to the oldest
  page. Use the opaque cursors unchanged.
- `changing`: select Last hour, open Ctrl+K, type `TEST-` and arrow down to
  Review local activity. The next refresh inserts New observation above it.
  Check the time filter and focused result do not change. Refresh with a
  selection in the search input too: check both ends of the selection.
- `slow`, `silent`, `timeout`, `busy`, `disconnected`, `denied`, `incompatible`,
  `malformed`, `invalid`, `incomplete`, `oversized`, `refused`, `cli`: verify
  loading, bounded waiting and distinct failure notices.
  `alerts-denied`: keep status, not a zero-alert result. `vanished`: select a
  listed alert and check the missing-record error. `reconnect`: retry the failed
  first read. `drop`: refresh twice. On the failed status read check that
  Reconnect replaces the snapshot. On recovery with the same host, boot and
  uptime, the retained records should reappear even with no new changes.
  `alerts-drop`, `detail-drop`, `processes-drop`, `processes-timeout`: fail a
  list, selected alert or Processes read after status succeeds. Check the
  connection label and absence of the green dot. Focus a review row for a
  minute to defer refresh; check staleness clears after manual refresh.
- With keyboard only, test Tab/Shift+Tab, Ctrl+K, arrows, Enter, Escape, search
  by title or rule ID, no matches, focus return, drawer at narrow widths,
  disabled controls, announced updates and motion suppression. At 760×600 and
  450×300 with scale 2, open navigation with Enter and tab from Close through
  Response mode. Open the definitions and check Off, Audit and Protect.
  Check Escape from the drawer returns to the menu. Scroll the main panel, drawer
  and search to the end. The document itself must have no vertical or
  horizontal overflow. Check the actual GTK/WebKit client separately per the
  design acceptance matrix.

## Visual acceptance summary (P10.2.8)

Keep evidence from the two layers separate:

- **Synthetic matrix** (this directory and its per-screen supplements:
  [overview](overview/README.md), [alerts](alerts/README.md),
  [processes](processes/README.md), [observations](observations/README.md) for
  Network and Files, [records](records/README.md) for Quarantine, Allowlist and
  Response log, [rules-settings](rules-settings/README.md)). Exercise all ten
  screens at 1280×800, 900×600 and 450×300. Empty, denied, stale, malformed
  and paged replies test rendering, not GTK, GNOME, agent behavior or access
  controls. Include the manual Overview scroll check, not just still frames.
- **Installed Ubuntu GNOME**
  ([tests/desktop/README.md](../desktop/README.md#installed-ubuntu-desktop-acceptance-p1036)):
  the guest harness targets ten screens on Xorg and only Overview and Alerts
  on native Wayland. Inspect the launcher, title bar, restored sidebar,
  search dismissal, login notifications and tray separately. Compare records
  with the guest CLI. A successful capture does not prove those interactions
  worked or that every screen displayed current data. Record the revision
  and session; do not carry results forward to another build.
