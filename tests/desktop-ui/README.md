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
fixture switch in the native client. Process fixtures follow the P5.1.3
CLI snapshot. Use `?case=seeding` or `?case=unsupported` for startup and CLI
compatibility checks.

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
  Select a notification and check the matching alert detail. Refresh the route.
- `long`: confirm literal angle brackets, Unicode, truncation and wrapping.
  `empty`: successful empty lists, not failed reads. `partial` and `truncated`:
  verify coverage notices for a full alert page and truncated status respectively.
- `slow`, `silent`, `timeout`, `busy`, `disconnected`, `denied`, `incompatible`,
  `malformed`: verify loading, bounded waiting and distinct failure notices.
  `alerts-denied`: keep status, not a zero-alert result. `vanished`: select a
  listed alert and check the missing-record error. `reconnect`: retry the failed
  first read. `drop`: refresh twice to exercise loss then recovery without old data.
  Leave a snapshot for over a minute and verify staleness clears after refresh.
- With keyboard only, test Tab/Shift+Tab, Ctrl+K, arrows, Enter, Escape, search
  by title or rule ID, no matches, focus return, drawer at narrow widths,
  disabled controls, announced updates and motion suppression. Check the actual
  GTK/WebKit client separately per the design acceptance matrix.
