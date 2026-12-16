# Linux desktop toolkit and runtime

- Date: 2026-12-16
- Task: P10.1.1
- Status: complete

## Question

Which Linux client can reproduce the [console and Hive views](../design/DESKTOP-APP.md)
now, without making a desktop runtime part of the service or CLI install?

## Summary

- A Rust shell with GTK 3 and system WebKitGTK 4.1 can use local HTML, CSS
  and SVG for all three reference layouts. The mockup is not a runtime asset.
- A small shell need not mean a small install. The system supplies a
  browser engine, helper processes and security updates.
- Ubuntu and Arch publish 4.1 packages. The CentOS Stream 9 spec checked
  below builds **4.0**, not proof of 4.1 availability. Gate desktop separately.
- These are documentation findings, not builds, installed-size comparisons,
  accessibility results or proof of a working X11 or Wayland session.

## Findings

### Trade-offs for this console

- **GTK 3 and WebKitGTK 4.1.** [GDK](https://docs.gtk.org/gtk3/running.html)
  offers X11 and Wayland. The [WebView](https://webkitgtk.org/reference/webkit2gtk/stable/class.WebView.html)
  accepts an in-memory document and implements the ATK interface. Semantic
  controls and a keyboard list equivalent to each SVG graph still need
  screen-reader checks. This keeps the render engine out of our executable
  but puts the native boundary and document policy under our review.
- **gtk4-rs with libadwaita.** [Safe Rust bindings](https://gtk-rs.org/gtk4-rs/stable/latest/docs/gtk4/),
  [X11 and Wayland](https://docs.gtk.org/gtk4/running.html) and a native
  [accessible widget tree](https://docs.gtk.org/gtk4/iface.Accessible.html)
  make this attractive for standard controls. The system provides GTK 4 and
  [libadwaita](https://gnome.pages.gitlab.gnome.org/libadwaita/doc/main/)
  instead of a web engine. We would rebuild the console layout and implement
  graph drawing, focus and semantics for the custom cells.
- **Tauri 2.** Similar layout and accessibility work to the direct WebView.
  [Tauri](https://v2.tauri.app/concept/architecture/) adds TAO and WRY to
  the Rust side. [WRY](https://github.com/tauri-apps/wry) recommends its GTK
  path for both display protocols; a raw window handle alone is X11-only on
  Linux. [Deb packaging](https://v2.tauri.app/distribute/debian/) still needs
  GTK 3 and WebKitGTK 4.1. Its packaging conveniences do not install our
  system service by themselves.
- **iced.** [Custom widgets](https://github.com/iced-rs/iced) fit the map.
  [0.14.0 features](https://docs.rs/crate/iced/0.14.0/features) enable X11,
  Wayland, wgpu and tiny-skia by default. Renderer code contributes to the
  Rust build instead of relying on WebKit. We would reimplement the layout;
  assistive access to those custom widgets is unverified.
- **Slint.** The [Winit backend](https://docs.slint.dev/latest/docs/slint/guide/backends-and-renderers/backend_winit/)
  supports X11 and Wayland. [1.19.1](https://docs.rs/crate/slint/1.19.1/features)
  enables accessibility by default. [Backend and renderer choices](https://docs.slint.dev/latest/docs/slint/guide/backends-and-renderers/backends_and_renderers/)
  change the linked code and system dependencies. A separate UI description
  and new graph semantics would replace the existing layout vocabulary.

### What a desktop install must supply

[WebKit2-4.1](https://webkitgtk.org/reference/webkit2gtk/stable/) uses GTK 3
and libsoup 3. The [migration guide](https://webkitgtk.org/reference/webkitgtk/stable/migrating-to-webkitgtk-6.0.html)
describes 4.0 (libsoup 2) and 6.0 (GTK 4) as different APIs. Neither is a
fallback. The project should revisit 6.0 if distributions retire 4.1.

- **Ubuntu Desktop.** [Ubuntu's package notice](https://ubuntu.com/security/notices/USN-8703-1)
  lists `libwebkit2gtk-4.1-0` and `libjavascriptcoregtk-4.1-0` for 24.04 and
  26.04 LTS. That is not evidence of a default install. Check each release,
  including 22.04, separately. Development packages are not a runtime check.
- **Arch Linux.** The x86_64 [gtk3](https://archlinux.org/packages/extra/x86_64/gtk3/files/)
  and [webkit2gtk-4.1](https://archlinux.org/packages/extra/x86_64/webkit2gtk-4.1/files/)
  file lists give the runtime names `libgtk-3.so.0`, `libwebkit2gtk-4.1.so.0`
  and `libjavascriptcoregtk-4.1.so.0`, plus WebKit helper programs. The
  [4.1 package](https://archlinux.org/packages/extra/x86_64/webkit2gtk-4.1/)
  alone (2.54.5-1 at review) reports 38.2 MB packaged and 138.6 MB installed,
  not counting dependencies. Those are not our binary sizes.
- **CentOS Stream.** The [Stream 9 webkit2gtk3 spec](https://gitlab.com/redhat/centos-stream/rpms/webkit2gtk3/-/raw/c9s/webkit2gtk3.spec)
  selects libsoup 2 and ships `libwebkit2gtk-4.0.so.*`. This neither supplies
  4.1 nor rules out another provider. A suitable runtime on Stream 9 or 10
  remains unverified. Do not infer compatibility from an RPM name.

### Native boundary

WebKit provides a [named script channel](https://webkitgtk.org/reference/webkit2gtk/stable/method.UserContentManager.register_script_message_handler.html)
and [navigation policy decisions](https://webkitgtk.org/reference/webkit2gtk/stable/signal.WebView.decide-policy.html).
Neither validates commands nor replaces a [restrictive content policy](https://w3c.github.io/webappsec-csp/).
[GDK](https://docs.gtk.org/gdk3/func.threads_init.html) requires main-thread
calls; the [Rust FFI guide](https://doc.rust-lang.org/nomicon/ffi.html)
explains callback lifetimes. Rust [Command](https://doc.rust-lang.org/std/process/struct.Command.html)
passes literal arguments. [Polkit](https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html)
places the authorization check in the privileged mechanism, not its client.

## Implications

Prefer the direct shell for P10.1.1. Keep UI assets local and the command
set small. The [shipped CLI](../../crates/ctl/README.md) already has JSON
reads; do not duplicate the agent or parse its human-readable output.

## Follow-up

P5.3.5 and P10.3.2: verify each architecture and release in clean guests,
including absent runtimes and CLI-only installs. Record the stripped client,
assets, compressed download and extra installed bytes on a stated baseline
separately. P10.2 and P10.3: validate actual windows, keyboard navigation
and assistive output under both display protocols before claiming support.
