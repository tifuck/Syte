# Isolated Respond routes

Synthetic typed `actions.list` and `allowlist.list` replies only. No CLI,
agent, native bridge or vault access. This supplement wraps the shared
fixture channel after [../fixture.js](../README.md), so the real
`Agent`, `Desktop` and shell validation run. Add both files in one script
hash for a temporary copy:

```sh
out=$(mktemp -d)
mkdir -p "$out/tests/desktop-ui" "$out/crates/desktop"
cp -R crates/desktop/ui "$out/crates/desktop/"
cp tests/desktop-ui/assemble.sh "$out/tests/desktop-ui/"
cat tests/desktop-ui/fixture.js tests/desktop-ui/records/fixture.js > "$out/tests/desktop-ui/fixture.js"
sh "$out/tests/desktop-ui/assemble.sh" --fixture > "$out/records.html"
```

Keep the **Fixture** label visible. Do not include these providers in a product
build. The reply contract follows [ctl](../../../crates/ctl/README.md#stored-allowlist-and-action-history):
one body `{boot_id, next_before, actions}` or `{boot_id, next_before, entries}`,
at most 32 actions or 8 entries, strictly descending positive signed 64-bit
decimal keys, and `before` exclusive. `next_before` is the last returned key or
`null`; a page ending in `1` cannot continue. Keys, cursors and wall-clock
nanoseconds are decimal strings; event IDs use the full unsigned 64-bit range.
Compare `boot_id` with status, never with a historical alert boot. The
browser rejects extra fields and truncated lists. It validates the reply
shape, not the caller's access or the agent's redaction.

- Actions: `seq`, `at`, `action`, `actor` (kind only: `agent`, `operator`,
  `rule`), `outcome`, `dry_run`, `alert: {boot_id, event_id} | null` and
  `allowlist: {id, scope} | null`. No actor identity, raw target, note or reason.
- Entries: `id`, `scope`, `added`, `expires` (`null` means no expiry), wire
  Text `value`, `rule` (`null` when no rule filter; never set on a `rule`
  scope), `reason` and `added_by: {id?, name?}`. For read-only callers the
  agent preserves the operator UID if present, omits the name and replaces
  the reason with `[redacted]`. The fixture supplies synthetic names and
  reasons to exercise rendering. Lineage values use NUL separators. Stored
  entries are not the engine's effective allowlist.

## Checks to run (with the browser automation)

Open `records.html?case=NAME` locally. Use each Respond route at 1280×800,
900×600 and 450×300 (200% scale), including enlarged text, and check the
console has no CSP or network errors.

- Default: three action rows on the first page in sequence order despite clock
  skew: refused dry-run `quarantine` with **Open alert**, `alert.reopen`,
  then `allowlist.add` with its entry reference. **Older** replaces the batch:
  three actions starting at `9007199254740992` or two allowlist entries starting
  at `13`. **Newest** returns. Quarantine filters the same batches: only the
  refused quarantine on the first, then two quarantine records, not a vault
  inventory. Allowlist shows the stored set: lineage with unknown added-by
  user, rule entry with no filter, hash and expiry times.
  Search by reason, scope, sequence or actor; combine with outcome/scope filter.
  **Open alert** references another boot in this fixture. Expect **Not found**,
  not the loaded alert with the same event number.
- `records-preexec`: filter Response log by pending. The `block_exec` row has
  actor `rule`, no dry run, alert link or allowlist. Details explain that
  execution may have been allowed. Quarantine excludes the row. Append
  `-actor`, `-preview`, `-alert`, `-allowlist` or `-action` to reject the whole
  page on both routes.
- `records-manual`: Response log shows all nine `manual.*` names across
  three batches, each with actor `operator`, **Open alert** and no allowlist.
  Quarantine shows only `manual.quarantine` (pending) and `manual.restore`
  (done) on the first page. Filter by pending: the inspector reports intent
  with unknown effect, not success. No vault state or response controls.
  Confirm the failed `manual.kill_tree` preview shows Dry run in Response log.
  Clear filters and check both failed and refused with and without Dry run
  across the batches. Older still works on the empty middle Quarantine batch.
- `records-manual-` with suffix `name`, `actor`, `alert`, `allowlist`, `extra`,
  `outcome` or `preview`: reject the whole page even on Quarantine, where the
  malformed third action would be hidden. `records-manual-live`: reject a
  non-preview simulation. `records-manual-legacy`: reject pending on an
  unprefixed quarantine action.
- `records-gap`: no quarantine actions on the newest page; Older still works.
- `records-empty`: successful empty page with no invented rows.
  `records-long`: literal angle brackets, Unicode, truncation, hex name and
  bidi controls; nothing executes as markup.
- `records-missing`: shell without the providers explains read unavailable.
  `records-denied`: permission refusal. `records-drop`: Older denies access,
  no stale detail. `records-retry`: first read times out, Refresh snapshot
  recovers. `records-slow`: change routes while pending; late results do not
  replace the new view.
- `records-clock`: each read advances the visible clock by 61 s. Start on
  Allowlist, choose Older (clock +122 s): entry 13 is expired, entry 12 is not
  yet. Open entry 12. Refresh (+183 s): the same older page and entry 12 stay
  selected, now expired with **Updated fixture reason**. Refresh again
  (+244 s): entry 12 was removed by the agent, so the detail is cleared without
  a stale record while the remaining entries stay. In a fresh document repeat
  on Response log: after two refreshes sequence 77 is removed and the
  selection is cleared, never shown for a removed row.
- `records-reboot`: choose Older (this flips the fixture boot), select a
  nonfirst row, then refresh. Status and the records provider change boot
  together. Expect the newest page, first matching record and reset filters,
  not a stale-snapshot error.
- `records-bounds`: first page has key `9223372036854775807` and timestamp
  `18446744073709551615`; Response log also has that maximum event ID. Older
  uses the exact maximum key and returns key `1` without a continuation.
  `records-zero` and `records-overflow`: reject keys of `0` and
  `9223372036854775808`. `records-reference`: reject the over-limit allowlist
  ID inside an action, even on Quarantine (no partial page).
  `records-action-extra` and `records-extra`: reject an added field in an
  action or the page. `records-empty-value`: reject an empty allowlist value.
  `records-last`: reject a continuation at key `1`.
- `records-stale`: boot mismatch marks Stale snapshot. `records-cursor`:
  invalid continuation rejected. `records-invalid`: dry-run action with an
  impossible outcome rejected, nothing retained.

Each rejection shows **Invalid response** (or the bridge error) and no rows,
partial page or retained inspector, and the shell connection label drops the
connected dot while the status read stays usable.
