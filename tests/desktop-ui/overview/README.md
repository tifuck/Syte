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
- Select PID 580 and inspect it; expect `{pid: 580, start_ns: '80'}`.
  Click the PID 501 cell; expect `{pid: 501, start_ns: '1'}`. Open both
  review cards and verify the full boot ID plus `/5` and `/4` respectively.
  Activate an activity bucket, inspect a reviewed record, then repeat and
  check that Back to activity restores keyboard focus. Last hour includes
  the open alert but not the reopened one. Return to Last 24 hours.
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
  Check `kernel.btf` is marked required and `bpf.lsm` shows its reason
  without degrading health. Check Explore processes. Compare shared `empty`,
  `alerts-denied`, `processes-timeout`, `partial`, `seeding`, `truncated`,
  `long`, `paged`, `slow` and `drop`. Change routes during a pending process
  read and check that its late result cannot replace the new screen.

## Coverage and loaded history

Use the same initialization script. On a fresh Overview, wait for the
process reply (`.ov-hive`, or **Boot ID changed** in `coverage-stale`).
Run `window.checkOverviewCoverage()` once per case. It checks the summary
with sensor details closed, opens Host details and ends on Network. This
fixture checks navigation, not a socket sample.

- `coverage-zero`: all four gauges on, six reported zero totals. No IP
  indicators; core agent health stays OK in all these cases.
- `coverage-off`: TCP attempts and all three file watches off.
- `coverage-partial`: missing TCP, systemd and missed-check counters, preload
  on and cron.d off. `coverage-legacy`: none of the new counters reported.
  `coverage-legacy-hook`: TCP attempts on with an explicit hook but no build flag.
- `coverage-conflict`: contradictory build and hook flags, invalid preload
  flag, duplicate cron.d and queue eviction counters. None implies zero or on.
- `coverage-truncated`, `coverage-stale`: a cut pipeline or a changed boot
  makes the summary unknown even though the reply contains positive flags.
- `coverage-losses`: TCP ring drops and unreadable attempts stay distinct.
  Four evictions and seven refusals are already in the eleven sensor drops.
  Missed automatic live checks retain the exact count above `2^53`.
  Abandoned checks appear in the details only.
- `coverage-saturated`: six live checks refused at capacity despite zero
  missed checks. Both counters appear separately in the summary and details.

For `partial` and `activity-retention`, run `await window.checkOverviewHistory()`
instead. It checks the first full page and refreshes. The former returns to
an unqualified count. The latter keeps the loaded-record scope after
truncation, including zero open in the last hour.
