# Design

The Monochrome and Watcher references come from
[ADR-0015](../decisions/0015-brand-and-desktop-app-design.md). P10 starts
before v1 under [ADR-0021](../decisions/0021-linux-desktop-runtime.md).
Use the working name `antimalware` pending Q18. Mockup data and browser
captures are design references only, not shipped content or live evidence.

## Contents

- [DESKTOP-APP.md](DESKTOP-APP.md): design spec: tokens, type, layout, the
  three reference screens, live data boundaries and the
  [visual acceptance plan](DESKTOP-APP.md#visual-acceptance) for every view.
- `logo/`: Watcher logo as SVG: `watcher-mark-light.svg` (for dark
  backgrounds), `watcher-mark-dark.svg` (for light backgrounds),
  `watcher-app-icon.svg`, and the status icon states
  `watcher-tray-alert.svg` and `watcher-tray-paused.svg`.
- `mockups/desktop-app.html`: static design mockup of the three
  screens. Open it in a browser; `?screen=ov`, `?screen=al` or `?screen=pr`
  picks a screen; adding `&bare` renders it unscaled at 1280x800. It loads the
  Geist fonts from Google Fonts. All data in it is fictional; addresses use
  documentation ranges.
- `screenshots/`: PNG captures of the mockup at 1280x800: `overview.png`,
  `alert-detail.png`, `processes.png`. Also real captures of the installed
  desktop app on Ubuntu 24.04 GNOME (X11, maximized, live audit-mode agent
  data, used by the top-level README): `syte-overview.png`,
  `syte-alerts.png`, `syte-processes.png`, `syte-rules.png`.

## Updating reference screenshots only

For product validation, capture the installed GTK/WebKit client on Ubuntu
Desktop in both X11 and Wayland sessions. Do not use the commands below as
proof of desktop behavior.

After changing the mockup, capture each screen with headless Chrome or
Chromium:

```sh
google-chrome --headless=new --hide-scrollbars --window-size=1280,800 \
  --virtual-time-budget=6000 --screenshot=docs/design/screenshots/overview.png \
  "file://$PWD/docs/design/mockups/desktop-app.html?screen=ov&bare"
```

Repeat with `screen=al` (`alert-detail.png`) and `screen=pr`
(`processes.png`).
