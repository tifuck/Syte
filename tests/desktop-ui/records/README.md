# Isolated Respond routes

Synthetic pages only. No CLI, agent, native bridge or vault access. To add the
read providers after the shell in a temporary copy of the [shared fixture](../README.md):

```sh
out=$(mktemp -d)
mkdir -p "$out/tests/desktop-ui" "$out/crates/desktop"
cp -R crates/desktop/ui "$out/crates/desktop/"
cp tests/desktop-ui/assemble.sh tests/desktop-ui/fixture.js "$out/tests/desktop-ui/"
cp tests/desktop-ui/records/fixture.js "$out/crates/desktop/ui/03-records-fixture.js"
sh "$out/tests/desktop-ui/assemble.sh" --fixture > "$out/records.html"
```

Keep the **Fixture** label visible. Do not include these providers in a product
build. The proposed `Desktop.actions({before?})` and `Desktop.allowlist({before?})`
return one page `{boot_id, next_before, actions}` or `{boot_id, next_before, entries}`.
At most 64 records in descending key order. `before` is exclusive. `next_before`
is the last key as a decimal string, or `null` at the end. Keys are positive;
times are decimal Unix nanoseconds. Compare the page boot with status, not with
historical alert IDs. Optional `truncated` or `incomplete` flags signal partial reads.

- Actions: `seq`, `at`, `action` (store name), `actor_kind`, `outcome`, `dry_run`
  (boolean), `alert?: {boot_id,event_id}` and `allowlist?: {id,scope}`. No raw
  targets, actor names or reasons. See [action history](../../../crates/store/README.md#action-history).
- Entries: `id`, `scope`, `added`, `expires` (null means no expiry); display
  `value`, `rule` (null means no rule filter), `reason` and `added_by: {id?,name?}`
  only as provided. Values use wire Text; lineage components use NUL separators.
  Absent fields are unavailable, not evidence of an active exemption.

## Checks to run (not results)

Open `records.html?case=NAME` locally. Use each Respond route at 1280×800,
900×600 and 450×300, including enlarged text. Check wrapping, scroll reach,
keyboard focus, announcements, Ctrl+K, Tab, Up/Down, Home/End, Enter, Escape, Back to
list and refresh. No view offers mutations or treats actions as vault contents.

- Default: three action rows on each page, in sequence order despite clock
  skew. Check refused dry run and **Open alert** for event 5, then the entry
  reference on `allowlist.add`. Older starts at `9007199254740992`; Newest
  returns to the first page. Quarantine shows one then two matching actions.
  Allowlist shows three then two entries. Inspect the expired lineage and
  missing metadata. Search by reason, scope, sequence or actor; combine with
  the outcome/scope filter. Check no matches, filter persistence and clearing.
- `records-gap`: no quarantine actions on page one. Older still works.
  `records-empty`: successful empty page. `records-partial`: coverage warning.
  `records-long`: literal angle brackets, Unicode, truncation and hex identity.
- `records-missing`: unsupported providers. `records-denied`: read permission
  refusal. `records-drop`: Older denies access; no stale detail. `records-retry`:
  first read times out, Refresh snapshot recovers. `records-slow`: change routes
  while pending; late results must not replace the new view.
- `records-stale`: boot mismatch. `records-cursor`: invalid continuation.
  `records-invalid`: dry-run action with an impossible outcome. Check rejection
  rather than partial success, empty data or retained records.
