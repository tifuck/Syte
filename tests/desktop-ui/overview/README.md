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
  alerts, 72 last-seen records across 24 buckets. Sensor totals are 5,824
  seen, 5,635 sent, 178 filtered and 11 dropped. Open the loss disclosure:
  queue refusals are not additional sensor drops. Expand a sensor with no
  sends and one with drops. Scroll to the last counter using the keyboard.
- Select PID 580 and inspect it; expect `{pid: 580, start_ns: '80'}`.
  Click the PID 501 cell; expect `{pid: 501, start_ns: '1'}`. Open both
  review cards and verify the full boot ID plus `/5` and `/4` respectively.
  Activate an activity bucket, inspect a reviewed record, then repeat and
  check that Back to activity restores keyboard focus. Last hour includes
  the open alert but not the reopened one. Return to Last 24 hours.
- `reuse`: same alerts, but PID 501 now starts at `50`. Only 580 should
  carry an open-alert mark. `reboot`: process boot differs from status;
  expect a refresh prompt, no cells and still-usable review rows.
- `quiet`: loaded alerts empty; process map and sensor totals unchanged.
  Check startup capabilities and Explore processes. Compare shared `empty`,
  `alerts-denied`, `processes-timeout`, `partial`, `seeding`, `truncated`,
  `long`, `paged`, `slow` and `drop`. Change routes during a pending process
  read and check that its late result cannot replace the new screen.
