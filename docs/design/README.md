# Design

Visual identity and the desktop app design for Syte, decided in
[ADR-0015](../decisions/0015-brand-and-desktop-app-design.md). Status:
reference design. Nothing here ships; the desktop app is built in phase P10,
after v1.

## Contents

- [DESKTOP-APP.md](DESKTOP-APP.md): design spec: tokens, type, layout, the
  three reference screens, and the data each screen needs from the core.
- `logo/`: Watcher logo as SVG: `watcher-mark-light.svg` (for dark
  backgrounds), `watcher-mark-dark.svg` (for light backgrounds),
  `watcher-app-icon.svg`, and the status icon states
  `watcher-tray-alert.svg` and `watcher-tray-paused.svg`.
- `mockups/desktop-app.html`: static, self-contained mockup of the three
  screens. Open it in a browser; `?screen=ov`, `?screen=al` or `?screen=pr`
  picks a screen; adding `&bare` renders it unscaled at 1280x800. It loads the
  Geist fonts from Google Fonts. All data in it is fictional; addresses use
  documentation ranges.
- `screenshots/`: PNG captures of the mockup at 1280x800: `overview.png`,
  `alert-detail.png`, `processes.png`.

## Updating screenshots

After changing the mockup, capture each screen with headless Chrome or
Chromium:

```sh
google-chrome --headless=new --hide-scrollbars --window-size=1280,800 \
  --virtual-time-budget=6000 --screenshot=docs/design/screenshots/overview.png \
  "file://$PWD/docs/design/mockups/desktop-app.html?screen=ov&bare"
```

Repeat with `screen=al` (`alert-detail.png`) and `screen=pr`
(`processes.png`).
