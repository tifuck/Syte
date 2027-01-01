# Rules and Settings screen fixtures

Isolated browser only. This supplies `rules.list`, `config.show` and
`update.status` replies through the shared fixture channel, exercising the
real JavaScript readers and shell, not the native bridge, CLI, access controls
or live agent. Keep the **Fixture** label and use the [shared capture plan](../README.md).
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

- Default: expand Rule sources; check missing status counters, exact generation,
  matching override, policy `protect` but effective `audit`, and disabled and
  deprecated rules. Use Next/Previous. Search `TEST-65` before and after Load more;
  only the second read returns this local rule. Check title, source and technique
  searches, combined filters, no matches and Clear filters. From search use Down,
  Up, Home, End, Enter to inspect and Escape to return. Check Ctrl K separately.
- Settings: expand **Rule list**, check Auto, then change sort and the row limit. Open View rules.
  Check order, limit and fit; fewer records fit in short windows.
  Preferences survive refresh and navigation, not reopening the document.
- `rules-empty`, `rules-long`, `rules-off`: pack refused and skipped entries;
  literal markup, Unicode and truncated text/probes; global off and off rules.
- `rules-invalid`: reject non-advancing offsets. This is not a stale publication:
  keep the sidebar modes, Settings configuration and startup probes.
  `rules-missing`, `rules-denied`,
  `rules-retry`: unsupported CLI, denial, and first-read denial followed by
  successful retry. Preferences should still work. `rules-slow`: switch routes
  during a read; late replies must not restore an old screen.

## Saved update status

Open Settings on a fresh `rules.html?case=NAME` per case. Wait for
**Updates** to finish loading and run `await window.checkUpdateStatus()`.
Check that no private detail, markup or “up to date” claim appears.

- `update-fetch`: `update download failed`, availability unknown.
- `update-activation`: `update installation failed; check installed version and service state`.
  Expect **Last observed version** (0.1.0), not **Installed version**,
  alongside the verified **Recorded manifest** (0.2.0). The other valid
  cases use **Installed version**. `update-legacy` keeps the version values
  but shows `update failed; details unavailable`.
- `update-success`: matching versions, no update available. `update-never`:
  no recorded check. Neither reports an error.
- `update-invalid`, `update-no-manifest` and `update-no-time`: invalid replies.
  `update-read-failure`: read unavailable. All four show a fixed unavailable
  message instead of status fields and keep **Administrator commands**.

## Experimental pre-exec status

In Settings, default shows an unsupported agent build. Use `rules-preexec-`
with each suffix below. Automatic rule enforcement stays unsupported and
rules remain in audit. No response controls should appear.

- `disabled`: no list selected. `inactive` and `audit`: configured but not
  armed in Protect and Audit respectively.
- `armed`: armed at snapshot, limited to eligible direct files in `/var/tmp`.
  Expand Pre-exec counters: seen `9007199254740993`, denied `2`, timed out
  `3`, saturated `4`, missed `5`, skipped (guard or rate limit) `7`, audit
  failures `8`, errors `9`. The skipped count reflects requests bypassed by
  a guard or rate limit, not protected executions.
- `partial`, `duplicate`, `conflict`: missing, duplicate or mode-inconsistent
  armed gauge. Show unknown status, not armed or disabled.

## Local IP list dates

Open Rules in a fresh `rules.html?case=NAME` for each case below. Once the
rows appear, run `window.checkRuleIpQuality()` in the console. It opens
**Rule sources** and returns `true` or throws. Verify all text fits by
scrolling the dialog at 450×300. Each case has 42 IP indicators and four
local IOC skips across all types, independent of the loaded IP list count.

- `rules-ip-mixed`: nine loaded local IP lists; one with a missing or unusable
  date, two future, three older than 30 UTC days. Dates are advisory, not trust or expiry checks.
- `rules-ip-zero`, `rules-ip-missing`: zero versus **Not reported** for an
  older agent. Neither needs a date breakdown.
- `rules-ip-partial`: truncated counters retain the reported counts. Missing
  and malformed values show **Not reported**, not zero or markup.

## Snapshot checks (planned)

Use a fresh document for each case. Check **both** Rules and Settings against
one status before retrying. A stale read must show **Stale snapshot** and a
retry button, not counters, rows, inspector, modes, running settings or probes.
Window preferences must remain usable. In the fixture console, check that
`Desktop.rules({offset})` rejects `-1`, `0.5`, `4294967296`, `null` and `"0"`
with **Invalid request** and no bridge message. Refresh before checking modes.

| Case | Status and screen replies | Expected |
| --- | --- | --- |
| Default | Matching `config.reloads` | Sidebar and Settings agree: effective `audit`, configured `protect`. One `config.show` per refresh. |
| `rules-no-counter` | No `config.reloads` | No current sidebar mode. Both routes render; Load more works. |
| `rules-stale` | Matching generation, different boot on first read | Both routes stale. |
| `rules-generation` | Pipeline array; first status `9007199254740992`, both reads `9007199254740993` | Both stale despite equal JS Numbers. Refresh and retry restores both. |
| `rules-generation-truncated` | Same mismatch in `{items,truncated:true}` | Same rejection and recovery; status truncation notice remains. |
| `rules-reload`, `rules-reload-reported` | Second page changes generation, without/with status counter | Load more discards the entire Rules view and shows stale. |
| `rules-restart` | Second page changes boot only | Same rejection; keyboard focus moves from Load more to retry. |

With `rules-reload-reported`, check the sidebar starts at effective `audit`,
configured `protect`. Load more returns generation `9007199254740992` instead
of `9007199254740993` on the same boot, once. Without refreshing, navigate to
Settings and back to Rules. Both must stay stale, with no sidebar modes,
Settings probes or rule rows, even though another first page would match.
Refresh and retry, load all 65 rules, then check Settings and the sidebar
again: modes, generation `9007199254740993` and both probes must return.

With `rules-reload-late`, start Load more, switch to Settings, then press F8
within 15 seconds. The late mismatch must remove already visible settings and
probes. Repeat in a fresh document, refreshing Settings before F8: the late
reply must not invalidate the replacement snapshot.

With `rules-boot-invalid`, start Load more and switch to Processes. The first
process reply after Load more has a different boot. Wait for **Stale snapshot**
and no sidebar modes, then press F8 within 15 seconds. The pending Rules page
returns an invalid offset. Expect **Last read: Invalid response** alongside the
stale notice, never the old modes. Check `Desktop.config()` rejects with
**Stale snapshot** and both routes stay stale. Refresh and retry: Settings,
both probes, sidebar modes and all 65 rules after Load more must return.
Compare `rules-invalid` alone: its invalid offset must not invalidate Settings.

## Late page focus checks (planned)

At 1280×800, use `rules-focus`, Settings → Rule list → Title, 8 per page → View rules. The first 64
rules share a title. Load more waits for **F8**; `TEST-65` then sorts first.
Release within 15 seconds to avoid the reader timeout. Reopen Rules for each
row. Start Load more by keyboard. While **Loading…**,
move to search, press Down then End to select `TEST-8`. Complete the action
below, then press F8. Expect `9–16 of 65 matches`, exactly one current row
`TEST-8`, and the same inspector ID, except where noted.

| Action before F8 | Focus after reply |
| --- | --- |
| Stay on the row | `TEST-8` on the new page. |
| Enter the inspector | Its heading. Escape returns to `TEST-8`. |
| Enter, then Tab | Back to list. Activating it focuses `TEST-8`. |
| Enter, Escape, Up | `TEST-7` and its inspector, `1–8 of 65 matches`. |
| Escape to search | Search, without changing selection. |
| Open Ctrl K | Command search; no focus theft by the list. |

Also release with focus still on Load more: when it disappears, focus must
move to search. Switch routes before F8 and verify the reply is ignored.
