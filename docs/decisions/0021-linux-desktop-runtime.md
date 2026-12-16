# 0021. Linux desktop runtime and local client boundary

- Status: Accepted
- Date: 2026-12-16
- Task: P10.1.1

## Context

On 2026-12-16 the owner requested the Linux GUI and installer now, alongside
CLI-only installs. This supersedes Q6's **timing** and the corresponding
post-v1 assumptions in ADR-0015 and ADR-0016. P10 keeps its number. The
[design](../design/DESKTOP-APP.md), always-on service and one-install model
(ADR-0015 to ADR-0017) stand. [Toolkit research](../research/2026-12-16-linux-desktop-toolkit.md)
compares the alternatives and distinguishes package evidence from validation.

## Decision

### One unprivileged window

Build `antimalware-desktop` in stable Rust. A GTK 3 window hosts one system
WebKitGTK 4.1 view. Reproduce the Monochrome console, Watcher mark and Hive
graphs with packaged HTML, CSS, JavaScript and SVG, not the fictional mockup.
The only language exception to ADR-0001 is local presentation JavaScript:
rendering, input and UI state. No TypeScript, server, listening socket,
network requests or external content (ADR-0007). The UI never runs as root,
starts the daemon or owns protection, storage or notification delivery.

- Serve no files. Load a self-contained document from immutable application
  bytes. Keep fonts local, with system fallbacks. No user-controlled resource
  paths, remote fonts, browser extensions, arbitrary file access or plugins.
- Apply CSP before any resource: `default-src 'none'`, `base-uri 'none'`,
  `form-action 'none'`, `connect-src 'none'`, `object-src 'none'`,
  `frame-src 'none'`; allow only build-hashed scripts and styles. Inline
  trusted SVG as markup. No `unsafe-inline`, `unsafe-eval` or dynamic code.
  Deny subsequent navigation, new windows, downloads and permission requests
  in the native client too. Keep the WebKit sandbox enabled.
- Treat even local agent fields as hostile. Pass typed data, not executable
  source. Render strings as text nodes, never as HTML, SVG markup, CSS,
  script or URLs. Never evaluate a response or expose a generic JS evaluator.

### Native boundary and control

Keep GTK, GLib and WebKit calls in one small Rust FFI boundary, not in the
agent. Match versioned runtime SONAMEs (`libgtk-3.so.0`,
`libwebkit2gtk-4.1.so.0`, `libjavascriptcoregtk-4.1.so.0` for JavaScriptCore)
and required symbols, not development symlinks. No 4.0 or 6.0 substitution.
Review each declaration against the matching headers. Require a `// SAFETY:`
comment on every `unsafe` block and independent review of the boundary. Check ABI, nullability, length and
encoding, GObject ownership, callback signatures and data lifetimes through
disconnect and window destruction. No unwinding across C. Keep GTK calls on
the main thread; discard late replies after teardown.

1. Expose a single typed message channel only to the bundled UI. Rust parses
   a closed request enum. Reject unknown operations, fields, invalid IDs and
   oversized inputs. Bound request and reply bytes, strings, rows, queues,
   concurrent children, stream buffers and timeouts. Cancel and reap children
   on timeout or close; never wait for a CLI operation on the UI thread.
2. For reads, Rust runs the shipped `antimalware-ctl` at its trusted absolute
   install path with `std::process::Command`, fixed argv per operation and
   `--json`. Only validated typed values fill defined argument slots. No shell,
   arbitrary flags, caller-selected program, environment or socket. Parse
   bounded JSON documents or lines per command, not terminal output. Report
   permission, protocol, loss, stale and unavailable states distinctly.
3. The [agent's peer roles](../architecture/OVERVIEW.md#local-ipc-ctl-to-agent)
   still decide access. The installer must arrange read access for the
   intended desktop user without making the socket public. Never elevate to
   recover a failed read. Keep unsupported changes disabled.
4. For a supported change, a separate, narrowly scoped system mechanism
   validates the caller, operation and target, asks polkit for administrator
   authorization for that action, then submits only that request to the
   agent. No general privileged command runner, password handling in the UI,
   or elevation of the window or renderer. Missing authorization, cancellation
   or denial means no change. Agent guards, mode, dry-run and audit rules
   still apply (ADR-0006). Never retry a mutation on reconnect.

### Install and release

- Keep `antimalware` for private testing while Q18 blocks rename and public
  packaging. The P5.3.5 portable bundle is an offline test path alongside,
  not a replacement for, the native packages in ADR-0017. Do not publish it.
- Target Ubuntu Desktop and Server, Arch Linux and CentOS Stream. Check the
  desktop runtime, helpers and display support per release and architecture.
  Explain unmet desktop prerequisites before making changes. Offer an
  explicit CLI-only install of the agent and `ctl` with no GUI dependency,
  display, session helper or desktop authorization requirement. Never silently
  downgrade a requested desktop install or claim unverified support.
- One desktop install includes the service, CLI, app and session helper. It
  enables and starts the service; closing the window ends only the client.
  Keep Q16's uninstall choice and non-interactive service retention.

## Alternatives considered

- **gtk4-rs and libadwaita:** safer native bindings, but bespoke graph and
  console widgets need a new implementation of the reference layouts.
- **Tauri:** similar Linux engine dependency with additional window and IPC
  layers for one fixed view. Its cross-platform packaging is not needed here.
- **iced:** useful custom rendering, but the map, keyboard traversal and
  assistive equivalents would need separate design and verification.
- **Slint:** adds a new UI language and renderer selection for the same work.

## Consequences

P10.1.4 owns the native boundary; P10.1.2 extends reads only where the
[CLI](../../crates/ctl/README.md) lacks data. P10.2.1 can build the shell
independently. We accept native review, system engine updates, process
startup cost and runtime variation in exchange for reusing the CLI contract
and keeping GUI dependencies out of the agent. Revisit this choice if 4.1
loses security maintenance or the required display or accessibility checks
fail. P10.1.3 and P10.2.8 require [actual installed-window evidence](../design/DESKTOP-APP.md#visual-acceptance),
not browser mockup screenshots. P10.3 validates install, login and lifecycle.
