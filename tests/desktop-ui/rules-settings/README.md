# Rules and Settings screen fixtures

Isolated browser only. This replaces the two **screen reads** before the shell
starts. It does not exercise the native bridge, CLI, access controls or live
agent. Keep the **Fixture** label and use the [shared capture plan](../README.md).
From the worktree root, supplement the existing fixture in a temporary copy
before hashing the scripts. Never add the supplement to product assets.

```sh
out=$(mktemp -d)
mkdir -p "$out/tests/desktop-ui" "$out/crates/desktop"
cp -R crates/desktop/ui "$out/crates/desktop/"
cp tests/desktop-ui/assemble.sh "$out/tests/desktop-ui/"
cat tests/desktop-ui/fixture.js tests/desktop-ui/rules-settings/fixture.js > "$out/tests/desktop-ui/fixture.js"
sh "$out/tests/desktop-ui/assemble.sh" --fixture > "$out/rules.html"
```

Open `rules.html` locally. Capture both routes at 1280×800, 900×600 and 450 CSS
pixels wide. Append `?case=NAME` to exercise the following cases:

- Default: expand Pack & counters; check missing status counters, exact generation,
  matching override, policy `protect` but effective `audit`, and disabled and
  deprecated rules. Use Next/Previous. Search `TEST-65` before and after Load more;
  only the second read returns this local rule. Check title, source and technique
  searches, combined filters, no matches and Clear filters. From search use Down,
  Up, Home, End, Enter to inspect and Escape to return. Check Ctrl K separately.
- Settings: change sort and page size, open View rules, check order and count.
  Preferences survive refresh and navigation, not reopening the document.
- `rules-empty`, `rules-long`, `rules-off`: pack refused and skipped entries;
  literal markup, Unicode and truncated text/probes; global off and off rules.
- `rules-reload`, `rules-restart`: Load more must discard the snapshot rather
  than combine generations or boots. Generation strings differ beyond JS integer
  precision. `rules-invalid`: reject non-advancing offsets.
- `rules-stale`, `rules-missing`, `rules-denied`, `rules-retry`: mismatched boot,
  missing methods, denial, and first-read denial followed by successful retry.
  Preferences should still work. `rules-slow`: switch routes during a read;
  late replies must not restore an old screen.
