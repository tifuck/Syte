# AGENTS.md

Map and rules for every agent and human working in this repository.

## Project

Real-time endpoint protection for Linux (working name `antimalware`): a
daemon and CLI that watch processes, files, network, logins and kernel
changes, detect malicious behavior as it happens and stop it when confident.
All on the host, no central server (ADR-0007). Linux, then Windows, then
macOS. Plan: [docs/PLAN.md](docs/PLAN.md).

## Repository map

```text
Cargo.toml, Cargo.lock      workspace; default members omit desktop, alert-ack, eBPF
rust-toolchain.toml         pinned toolchain; clippy.toml, rustfmt.toml, deny.toml
crates/
  common/                   event schema, IPC messages, config types, ids, errors
  trusted-files/            agent.toml reader shared by agent and ctl
  sensor-linux/             userspace sensors: eBPF loader, fanotify, netlink, procfs
  sensor-linux-ebpf/        kernel-side eBPF programs (MIT OR GPL-2.0-only)
  engine/                   detection: process tree, rules, IOC, FIM, scoring
  response/                 actions: kill, suspend, quarantine, block, isolate
  store/                    SQLite store: alerts, baselines, quarantine, allowlists, audit
  agent/                    daemon: sensors -> engine -> response -> store -> outputs
  ctl/                      admin CLI over a unix socket, plus antimalware-session
                            (login notifications and tray indicator)
  desktop/                  unprivileged GTK 3 / WebKitGTK 4.1 app, 10 screens, read-only
  alert-ack/                proposed polkit helper for desktop alert acks (not installed)
rules/                      detection content: behavior/, yara/, ioc/, fim/, pack.manifest
packaging/                  systemd unit, default agent.toml, portable bundle.sh and
                            install.sh, desktop/, session/, alert-ack/ assets
tests/
  integration/              privileged sensor, daemon and CLI tests (VM only)
  scenarios/                benign ATT&CK emulations, one per rule (VM only)
  desktop/                  native desktop capture in a VM
  desktop-ui/               isolated UI document checks
scripts/                    check-hygiene.sh, vm-test.sh, ebpf-build.sh, progress.sh,
                            hooks/, tests/
docs/                       PLAN.md; architecture/ (design), decisions/ (ADRs),
                            design/, research/, progress/ (history)
.github/workflows/ci.yml    lint, test, deny, hygiene, secrets, ebpf, vm; release.yml
                            draft GitHub release on v* tags (signed offline)
```

Each directory's README states its purpose and status; update it, and
`docs/architecture/`, in the branch that changes them. Decisions: a new ADR
(supersede, never edit, an accepted one). Research: a dated
`docs/research/YYYY-MM-DD-<topic>.md` with a source for every claim.

## GitHub workflow and handoff

1. Start every session on an up-to-date `main` in the main checkout:
   `git fetch origin && git merge --ff-only origin/main`.
2. Work on a branch in a worktree under temp, never in the main checkout:

   ```sh
   MAIN="$(git worktree list --porcelain | head -n 1 | cut -d' ' -f2-)"
   WT="${TMPDIR:-/tmp}/antimalware-wt/<slug>"
   git worktree add -b <type>/<slug> "$WT" origin/main && cd "$WT"
   ```

   Types: `feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `research`.
   Stage explicit paths; commit often. `docs/progress/` is history: a PR
   that changes it fails the hygiene check.
3. Before opening a PR, run the checks below for what you changed, and the
   hygiene scan of the whole branch:
   `sh scripts/check-hygiene.sh --range origin/main...HEAD`.
4. Handoff: push, open a PR, wait for every CI job (including hygiene and
   secrets) to pass, then merge into `main`, delete the branch, remove the
   worktree and its target dir, and update the main checkout. The worktree
   goes first: a branch checked out there cannot be deleted locally.

   ```sh
   git push -u origin <branch>
   gh pr create --base main --fill
   gh pr checks --watch --fail-fast       # fix, push and repeat until green
   cd "$MAIN" && rm -rf "$CARGO_TARGET_DIR" && git worktree remove "$WT"
   gh pr merge <branch> --merge --delete-branch
   git fetch origin && git merge --ff-only origin/main
   ```

Never force-push, rewrite pushed history, skip hooks (`--no-verify`) or
change git config.

## Build and test

Run from the worktree root. Build output goes to disk outside the repo and
outside tmpfs, one directory per worktree:

```sh
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/antimalware/target/$(basename "$(git rev-parse --show-toplevel)")"
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked        # --workspace includes desktop, alert-ack, eBPF
cargo test --workspace --locked
cargo deny check
sh scripts/check-hygiene.sh             # staged changes and untracked files
sh scripts/tests/check-hygiene-test.sh
sh scripts/tests/progress-test.sh
sh scripts/tests/release-scripts-test.sh
sh packaging/install-test.sh            # also --desktop-removal, --desktop-userns
shellcheck scripts/*.sh scripts/hooks/pre-commit scripts/tests/*.sh packaging/get-syte.sh packaging/sign-release.sh
```

Desktop and helper builds: `-p antimalware-desktop`, `-p antimalware-alert-ack`
(they link the system GTK/WebKit/GIO runtime). Running the agent and CLI:
`crates/agent/README.md`, `crates/ctl/README.md`.

## Safety and security boundaries

- **Never on the workstation**: anything that needs root, loads eBPF,
  uses fanotify permission events, changes nftables, enforces, installs, or
  runs the agent. Use a disposable KVM guest (`scripts/vm-test.sh`,
  `tests/README.md`).
- **Response** (ADR-0006): default mode is audit (detect only). Enforcement
  checks allowlists and the critical-process guard, supports dry-run and has
  tests. No rule auto-kills by default.
- **Untrusted input** (scanned files, packets, `/proc`, events, rules, socket
  messages): bound sizes, set timeouts, never panic.
- **`unsafe`** only at FFI and eBPF boundaries, each block with `// SAFETY:`.
- **Languages and dependencies**: Rust (ADR-0001, ADR-0002), C only for
  CO-RE shims (ADR-0010); new crates on the ADR-0009 license allowlist.

## Never commit

The repository is public. `scripts/check-hygiene.sh` and gitleaks enforce
this in CI; also read your diff for what patterns cannot catch.

- Secrets: tokens, passwords, API keys, private keys, `.env` files,
  webhook URLs with tokens, signing keys. A test key that must be committed
  is named `*-TEST-ONLY*`.
- Machine data: home, user and temp paths (`/home/<user>`, worktree and
  agent temp dirs), real usernames, hostnames, public or internal IPs, MAC
  addresses, serial numbers. Use `~`, `/home/<user>`, `example.com`,
  `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`.
- Malware or live samples, anywhere. Generate test artifacts at runtime.
- Third-party rules or IOC lists without a license check recorded in that
  directory's README (ADR-0009).
- Build output, logs, databases, quarantine, packet captures, VM images.
