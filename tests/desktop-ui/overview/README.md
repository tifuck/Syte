# Overview capture cases

Use the [isolated fixture document](../README.md), not the native client. The
shared cases work without this extension. For a denser snapshot, load
`tests/desktop-ui/overview/fixture.js` as a browser initialization script
**before** opening `fixture.html`. For example, with an existing Playwright
page and the repository as the working directory:

```js
await page.addInitScript({ path: 'tests/desktop-ui/overview/fixture.js' });
await page.goto(fixtureUrl + '?case=overview');
```

The script extends the synthetic bridge only for the following cases. Keep the
visible Fixture label, use UTC and capture the same states at 1280×800,
900×600 and 450×300 CSS pixels at 2×. These are expected observations, not results.

- `overview`: last 24 hours, 229 processes in six parent groups, two open
  alerts, 72 last-seen records across 24 buckets. Sensor totals are 5,820
  records seen, 5,635 accepted, 178 filtered and 11 dropped. The process
  bar spans 55.67% (3,240 of 5,820 records), the scanner bar is empty.
  Expand both. Four accepted process events were later evicted. These and
  seven refused kernel events are the 11 drops, not 11 more attempts.
  Scroll to the last loss counter using the keyboard.
- On a fresh `?case=overview` at 450×300 and 400×300, run
  `window.checkOverviewRange()`. The native selector keeps focus through
  **Last hour** (2 loaded alerts) and **Last 24 hours** (72). At 400×300
  the compact labels are `1h` and `24h`; option text and live announcements
  retain full range names at both sizes. The chart section’s `aria-labelledby`
  must reference its visible **Alerts over time** heading. This checks the
  document, not screen reader output.
- Scroll regression: start at the top of a fresh `?case=overview` at 450×300.
  Wheel down over `#topbar`, then run `window.checkOverviewScroll('toolbar')`.
  Neither the document nor `#main` should move. Next wheel down over the
  Overview content, wait for `#main` to scroll and run `window.checkOverviewScroll()`.
  The check leaves range keys alone, uses End from Refresh to reach the last
  panel and Home to return to the top with focus in `#main`. The toolbar and
  menu button must stay visible throughout. Use real wheel input or browser
  automation that sends trusted wheel events, not `dispatchEvent` or stills.
  Repeat separately in the installed GTK/WebKit window.
- Open **Process map**, select PID 580 and inspect it; expect `{pid: 580, start_ns: '80'}`.
  Click the PID 501 cell; expect `{pid: 501, start_ns: '1'}`. Open both
  review cards and verify the full boot ID plus `/5` and `/4` respectively.
  Expand **Alert history** and activate a bucket in **Alerts over time**, inspect a reviewed record, then
  repeat and check that **Back to chart** restores keyboard focus. Last hour
  includes the open alert but not the reopened one. Return to Last 24 hours.
- `reuse`: same alerts, but PID 501 now starts at `50`. Only 580 should
  carry an open-alert mark. `reboot`: process boot differs from status;
  expect Stale snapshot, no green connection indicators, a refresh prompt,
  no cells and still-usable review rows. Refresh: matching boot IDs restore
  Connected and the map.
- `selection`: select PID 580 (start `80`). Refresh once per step, waiting
  for the process reply and staying on Overview:
  1. Rows reverse; the picker and highlighted cell still identify 580/80.
  2. PID 580 now starts at `998`. Expect a missing 580/80 notice, no
     highlight and disabled Inspect. Do not choose a replacement yet.
  3. Empty snapshot: keep the missing notice, no inspection controls.
  4. The original key returns; restore the highlight and enable Inspect.
  5. Status and process replies agree on a new boot. Even with the same
     key, show a different-boot notice and disable Inspect. Choose another
     row; the notice clears and Inspect opens that exact process.
- `quiet`: loaded alerts empty; process map and sensor totals unchanged.
  Open **Monitoring details** and **Startup capabilities**.
  Check `kernel.btf` is marked required and `bpf.lsm` shows its reason
  without degrading health. Check **Process map → Process list**. Compare shared `empty`,
  `alerts-denied`, `processes-timeout`, `partial`, `seeding`, `truncated`,
  `long`, `paged`, `slow` and `drop`. Change routes during a pending process
  read and check that its late result cannot replace the new screen.

## Protection status

With the same initialization script, open each `?case=protection-…` below
on a fresh Overview. Wait for the process map, then run
`await window.checkOverviewStatus()` once. It checks Overview and Settings,
including required versus optional checks, generation and observation time.
In current Settings snapshots, expect two visible `dt`/`dd` pairs in order:
**Effective global rule mode** (`audit`) and **Configured mode** (`protect`),
both `off` in `protection-optional`. Only the effective value has the mode
pill. Also run the helper on fresh `?case=config-denied` and `?case=config-stale`
pages. Settings must show **Access denied** or **Stale snapshot** respectively,
with neither mode label nor pill. These are synthetic snapshots; an armed
pre-exec label is not a live denial.

- `protection-live`: complete scan and verified write. Distinguish the audit
  default, one override and pre-exec arming. Seven failed TCP connections
  are not sensor losses. Ordinary process expiry and thread filtering are
  not gaps. Last successful checks: manual scan 17 s ago, delivery 0 s ago,
  observations 4 s ago, probes 273600 s ago; exec, fork, exit and TCP unknown.
  These ages are relative to the snapshot, not event times. Advancing the
  clock one minute removes live verdicts and both Settings mode labels.
- `protection-ages`: `await window.checkOverviewStatus()` checks the age
  and operation labels on both screens without horizontal overflow. The
  exec age is unknown, the fork age is 0 s and past successes do not hide
  degraded UDP or alert-stream checks. A stream write is not client receipt.
- `protection-losses`: seven nonzero loss counters and degraded process,
  file and process-tree checks.
- `protection-seed-race`: two rejected startup records leave optional
  `tree_seed_history` unknown (partial seed possible). This advisory does not
  establish live event loss. Required `process_tree` stays live and agent
  health stays OK.
- `protection-optional`: healthy despite paused UDP and DNS, Downloads
  requested but awaiting restart, and user persistence off. Rule default
  **Off** does not pause collection. The previous generation's scan is stale.
- `protection-delivery`: over budget, zero commits, two matches in a partial
  scan, one finding queued and one dropped. Check exact loss and retry counts
  above 2^53. Refresh verifies a write without erasing historical losses.
- `protection-unavailable`: refused pack, zero active rules, no effective
  detector, partial scan and unavailable store. Committed alerts are unknown,
  not zero. `protection-missing`: unknown delivery and scan completion.
  `protection-legacy`: no coverage report, active rule count unknown and
  no inferred write or scan.
- `protection-private-yara` and `protection-public-yara`: both report three
  YARA definitions and no IOC hashes. Private helpers alone leave the scan
  unknown even after a contradictory live check on refresh. Only the
  public-rule case shows complete checks.
- `protection-queued`, `protection-excess`, `protection-no-scan-row`: keep
  contradictory totals visible but do not infer completion from inconsistent
  counts or a missing check. `protection-conflict`: duplicate DNS and scan
  checks are unknown. `protection-truncated`: no live verdict from a cut list.
- `protection-stale-scan`: stale generation despite a positive check.
  `protection-boot`: another boot's scan is stale; hide its finding counts.
  `protection-generation`: inconsistent generations suppress the report and
  health verdict on both screens.
- `protection-limit`: all 64 checks must fit. The helper also rejects an
  extra check, invalid reasons, monitor types, boot IDs and out-of-range counts.

## Coverage and loaded history

Use the same initialization script. On a fresh Overview, wait for the
process reply (`.ov-hive`, **Boot ID changed** in `coverage-stale` or
**Disconnected** in `coverage-disconnected`).
Run `window.checkOverviewCoverage()` once per case. It checks the summary
with sensor details closed, opens Host details and ends on Network. This
fixture checks navigation, not a socket sample.

- `coverage-zero`: TCP attempts and five system watch flags on, zero optional
  watched directories and zero losses. Missing optional directories do not
  trigger loss warnings. No IP indicators; initial agent health is OK.
- `coverage-home-default`: no `sensor.home.*` counters, but download totals
  are reported as zero. Expect **not reported (off by default)**, not an
  inferred configuration, unsupported feature or warning.
- `coverage-off`: TCP attempts and all five system watch flags off. Zero
  watched home directories does not establish whether an option is enabled.
- `coverage-downloads`: profile.d off, exact startup and crontab watch on.
  Two Downloads and seven user persistence directories watched. Verified
  hash counts above `2^53` retain precision; they do not count completed
  YARA scans. Misses and capacity refusals stay separate from overall live
  totals. Sensor details show expired watches and rejected records.
  In Settings, expand **Optional home monitoring**. Check both restart-only
  options are described without claiming that either is enabled.
- `coverage-partial`: missing TCP, systemd and missed-check counters, preload
  on and cron.d off. `coverage-legacy`: none of the new counters reported.
  `coverage-legacy-hook`: TCP attempts on with an explicit hook but no build flag.
- `coverage-conflict`: contradictory build and hook flags, invalid preload
  flag, duplicate cron.d and queue eviction counters. None implies zero or on.
- `coverage-truncated`: a cut pipeline makes the summary unknown even with
  positive flags. `coverage-stale` and `coverage-disconnected`: a boot change
  or disconnect during the process read removes the earlier health verdict
  and report. Coverage and losses are unknown until refreshed.
- `coverage-losses`: TCP ring drops and unreadable attempts stay distinct.
  Four evictions and seven refusals are already in the eleven sensor drops.
  Missed automatic live checks retain the exact count above `2^53`.
  Abandoned checks appear in the details only.
- `coverage-saturated`: six live checks refused at capacity despite zero
  missed checks. Both counters appear separately in the summary and details.

For `partial` and `activity-retention`, run `await window.checkOverviewHistory()`
instead. It checks the first full page and refreshes. `partial` returns to
an unqualified count. `activity-retention` keeps **1 open in loaded records**
after truncation. **Last hour** shows **0 open in loaded records** and
**Some alerts may be missing.** Expect the live status text:
`Last hour · 0 loaded alerts · Activity: 60 in selected range · Partial alert history`.
