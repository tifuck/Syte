# AGENTS.md

**This entire repository is public, including this file.** Treat every
pushed branch, tag, commit and its metadata, PR (even a draft or closed PR),
comment, CI log, screenshot and published release asset as public. Deleting
an item or reverting a commit does not make previously exposed data private.
Keep private operational notes outside the repository, not on a local branch.

Map and rules for every agent and human working in this repository.
Update it in the change that makes it untrue. Durable instructions only:
no changelog, status, trackers or style rules.

## Project

**Syte** is a local Linux endpoint monitor (ADR-0007, ADR-0023). The
daemon observes process activity and reports matches without enforcing.
[Plan](docs/PLAN.md) and [current coverage](docs/status/README.md).

## Repository map

```text
Cargo.toml, Cargo.lock      workspace; default members omit desktop, alert-ack, eBPF
rust-toolchain.toml         pinned toolchain; clippy.toml, rustfmt.toml, deny.toml
crates/
  common/                   event schema, IPC messages, config types, ids, errors,
                            release manifest and signature check
  trusted-files/            agent.toml reader shared by agent and ctl
  sensor-linux/             userspace eBPF loader and procfs observations
  sensor-linux-ebpf/        kernel-side eBPF programs (MIT OR GPL-2.0-only)
  engine/                   detection: process tree, rules, IOC, YARA-X, alerts
  response/                 guarded manual actions and receipt-based recovery
  store/                    SQLite: alerts, incidents, allowlists, audit, opt-in socket history
  agent/                    daemon: sensors, detection, store and control socket
  ctl/                      admin CLI over a unix socket (incl. update), plus
                            syte-session (login notifications and tray indicator)
  desktop/                  unprivileged GTK 3 / WebKitGTK 4.1 app, 10 screens, read-only
  alert-ack/                proposed polkit helper for desktop alert acks (not installed)
rules/                      detection content: behavior/, yara/, ioc/, fim/, pack.manifest
packaging/                  systemd units, default agent.toml, portable bundle.sh and
                            install.sh, get-syte.sh, sign-release.sh, desktop/,
                            session/, alert-ack/ assets
tests/
  integration/              VM sensor, daemon and CLI tests; offline network verifiers
  scenarios/                benign ATT&CK emulations, one per rule (VM only)
  desktop/                  native desktop capture in a VM
  desktop-ui/               isolated UI document checks
scripts/                    check-hygiene.sh, vm-test.sh, vm-live-alert.sh,
                            ebpf-build.sh, ebpf-object-check.sh, release.sh,
                            hooks/, tests/
docs/                       PLAN.md; architecture/ (design), decisions/ (ADRs),
                            design/, research/, status/ (implemented and remaining)
.github/workflows/ci.yml    lint, test, deny, hygiene, secrets, ebpf, vm; release.yml
                            draft GitHub release on v* tags (signed offline)
```

Each directory's README states its purpose and status; update it, and
`docs/architecture/`, in the branch that changes them. Decisions: a new ADR
(supersede, never edit, an accepted one). Research: a dated
`docs/research/YYYY-MM-DD-<topic>.md` with a source for every claim.

## GitHub workflow and handoff

1. Your first action in every session is syncing the main checkout with
   GitHub: `git fetch origin && git merge --ff-only origin/main`. Then run
   `git worktree list`: other worktrees may hold another agent's work in
   progress. Never edit, check out, reset, remove or reuse them or their
   branches; pick a new slug for your own.
2. Work on a branch in a worktree under temp, never in the main checkout:

   ```sh
   MAIN="$(git worktree list --porcelain | head -n 1 | cut -d' ' -f2-)"
   WT="${TMPDIR:-/tmp}/syte-wt/<slug>"
   git worktree add -b <type>/<slug> "$WT" origin/main && cd "$WT"
   ```

   Types: `feat`, `fix`, `docs`, `chore`, `refactor`, `test`, `research`.
   Stage explicit paths; commit often. Keep implementation status in
   `docs/status/` only: update `README.md` for working features and
   `REMAINING.md` for gaps in the same PR as the code (ADR-0024).
   Use PRs for handoff, not per-task files or direct commits on `main`.
   The only pushes to `main` are PR merge commits (step 5, or
   `scripts/release.sh` for version PRs); the main checkout is used only
   for syncing and merging.
3. Before pushing, review every outgoing commit, not just the final diff.
   Check tracked files, author and committer identities, screenshots and
   attachments. Use a GitHub-provided noreply email for every commit,
   merges included. Never let GitHub create commits (`gh pr merge`, the
   merge button, web edits): it signs them with the account's email, not
   the local identity. Stop if the identity or content would disclose
   private information. Push only the intended ref, never all local refs.
   Run the checks below for what you changed and the whole-branch scan:
   `sh scripts/check-hygiene.sh --range origin/main...HEAD`.
4. **Opening a PR includes merging it and cleaning up.** Treat “push and
   open a PR”, “create a pull request” and equivalent requests as the full
   handoff unless the user explicitly asks for a draft, review only or to
   leave it open. Do not stop at the PR URL or ask separately about merging.

   Once the PR is open, the work is no longer local-only: remove the clean
   worktree right away, without being asked. This applies to every agent,
   main or subagent, for each worktree it created. To fix CI or conflicts,
   re-create it with `git worktree add "$WT" <branch>` and remove it again
   after pushing.

   ```sh
   git push -u origin <branch>
   gh pr create --base main --fill
   cd "$MAIN" && git worktree remove "$WT"
   gh pr checks <branch> --watch --fail-fast
   ```

   Wait for every CI job, including hygiene and secrets, on the latest
   commit. No checks immediately after a push does not mean CI passed.
   Fix failures. For conflicts, fetch and merge `origin/main` into the PR
   branch, resolve conflicts preserving both changes, and rerun affected
   checks. Push and repeat until green. If a conflict needs a product
   decision, or required approval blocks merging, report the blocker and
   keep the branch. Never bypass protections.
5. Merge the PR branch into `main` as soon as checks and approvals allow:
   create the merge commit locally, with the noreply identity, in the main
   checkout and push it. GitHub then reports the PR as `MERGED`. The branch
   must already contain `origin/main`, so the merge is exactly what CI
   tested; otherwise merge `origin/main` into the branch, push and wait
   for CI again (step 4).

   ```sh
   cd "$MAIN" && git fetch origin && git merge --ff-only origin/main
   git merge-base --is-ancestor origin/main origin/<branch>
   git merge --no-ff -m "Merge pull request #<number> from tifuck/<branch>" origin/<branch>
   sh scripts/check-hygiene.sh --range origin/main..HEAD --no-branch-rule
   git push origin main                  # never --force
   gh pr view <number> --json state      # MERGED
   ```

   If the push is rejected because `main` moved, undo the local merge with
   `git reset --keep HEAD~1` and start step 5 again. Verify `MERGED`
   before cleanup.

   After confirming the merge, remove the PR worktree if it still exists,
   and its dedicated build directory. Delete the remote branch, then the
   local branch, and verify both are gone. The worktree must go before the
   local branch.

   ```sh
   git worktree remove "$WT"           # only if re-created after the PR opened
   git push origin --delete <branch>     # only if still present and unchanged
   git branch -d <branch>
   ```
6. **Report the version after cleanup.** An ordinary PR does not authorize
   a version bump, tag or release. If the PR did not bump the workspace
   version, say “No version bump was made. Would you like one?” Include the
   current version and proposed next patch. Skip the question when the user
   already decided or the PR itself bumped the version. With the offer, list
   what must be fixed before a release (Releases, step 1). A yes to a bump
   means `sh scripts/release.sh --bump-only X.Y.Z` (see Releases), not
   permission to tag, sign or publish.

Never force-push, rewrite pushed history, skip hooks (`--no-verify`) or
change git config.

The `secrets` job (gitleaks) scans every commit of every branch on the
remote, and it flags key-shaped literals even when they are fake. A flagged
commit fails every PR until its branch is gone, and a follow-up commit does
not help: squash the work onto a new branch, open a new PR and delete the
old branch. Derive test keys at runtime.

## Build and test

Run from the worktree root. Build output goes to disk outside the repo and
outside tmpfs, one directory per worktree:

```sh
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/syte/target/$(basename "$(git rev-parse --show-toplevel)")"
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked        # --workspace includes desktop, alert-ack, eBPF
cargo test --workspace --locked
cargo deny check
sh scripts/check-hygiene.sh             # staged changes and untracked files
sh scripts/tests/check-hygiene-test.sh
sh scripts/tests/progress-test.sh
sh scripts/tests/release-scripts-test.sh
sh scripts/tests/release-handoff-test.sh
python3 -I -B tests/integration/network-visibility-test.py
python3 -I -B tests/integration/network-evidence-test.py
python3 -I -B tests/integration/network-detection-test.py
sh packaging/install-test.sh            # also --desktop-removal, --desktop-userns
shellcheck scripts/*.sh scripts/hooks/pre-commit scripts/tests/*.sh packaging/get-syte.sh packaging/sign-release.sh
```

Desktop and helper builds: `-p syte-desktop`, `-p syte-alert-ack`
(they link the system GTK/WebKit/GIO runtime). Running the agent and CLI:
`crates/agent/README.md`, `crates/ctl/README.md`.

- `cargo test -p syte-ctl` alone fails its CLI tests: they run the agent
  binary with its `test-hooks` feature, which only the agent's own tests
  enable. Use `cargo test -p syte-agent -p syte-ctl` or `--workspace`.
- `crates/ctl/tests/update.rs` needs the `openssl` 3 command and `TMPDIR`
  unset or under `/tmp`.
- Clippy fails on `unwrap`, `expect`, `panic!`, `todo!`, `dbg!` and
  truncating casts outside test code.
- `cargo build --workspace` builds the eBPF crate for the host only. The
  real objects come from `sh scripts/ebpf-build.sh` (nightly, bpf-linker,
  clang; `crates/sensor-linux-ebpf/README.md`). `packaging/bundle.sh` needs
  the object of the same commit and its SHA-256 (`packaging/README.md`).
- Shipped binaries must need no glibc symbol newer than 2.34 (`bundle.sh`
  checks). Start child processes through
  `crates/ctl/src/bin/session/spawn.rs`, not `std::process::Command`.
- A change to `packaging/agent.toml` needs the new `default_config` hash in
  `packaging/install.sh`.

## Releases

Releasing is separate from merging and happens only on request, in this
order ([details](scripts/README.md#optional-release)). Run every step from
the clean, current main checkout; `sh scripts/release.sh --dry-run`
previews any of them.

1. **Check for blockers** before offering or running a bump. Read the
   limits and release notes of every PR merged since the last tag, and run
   `sh scripts/release.sh --dry-run --bump-only X.Y.Z`. Tell the user what is
   open. Fix it first, except what needs the new version.
2. **Bump** (the user said yes in workflow step 6):
   `sh scripts/release.sh --bump-only X.Y.Z`. It opens the version PR,
   waits for CI, merges it as in workflow step 5 and cleans up. No tag or release.
   If `rules/pack.manifest` changed since the last tag, the bump includes a
   second PR right after it that sets `#min_agent` to the new version
   ([steps](rules/README.md#pack-manifest)). It cannot come earlier: an agent
   refuses a pack that asks for a newer one. The script refuses a draft
   without it.
3. **Draft** (only on an explicit release request):
   `sh scripts/release.sh X.Y.Z`. It bumps first if needed, waits for CI
   on `main`, pushes tag `vX.Y.Z` and waits for `release.yml` to build an
   unsigned draft GitHub release. It stops there.
4. **Sign and publish** (part of an explicit release request: a draft is
   not a release, and GitHub shows the old version until this is done). On
   the maintainer's machine, read `~/.config/syte-maintainer.md`, a private
   note with the exact command, and run it. Never print, copy or move the
   key, and never copy the note into the repository, a PR or a log. Without
   `minisign` installed and without root, unpack the distribution's package
   into a private temp directory (`apt-get download minisign`,
   `dpkg-deb -x`) and put its `usr/bin` on `PATH`. If there is no note or
   signing fails, give the maintainer
   `sh packaging/sign-release.sh --publish vX.Y.Z` and the error. Then
   check that GitHub shows the version as Latest. Hosts install it with
   `syte-ctl update apply` or opt-in automatic updates.

Never choose a different version to work around an existing tag, failed
build or conflicting version PR.

The version is `[workspace.package] version` in `Cargo.toml`; the tag must
be `v<version>`. `release.yml` builds a draft release; it is signed on the
maintainer's machine with `packaging/sign-release.sh`. The signing key
never enters CI or the repository (ADR-0012). `release.yml`, `get-syte.sh`,
`sign-release.sh` and `crates/common/src/update.rs` share the release asset
names and the manifest format: change them together
(`docs/architecture/UPDATES.md`).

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

`scripts/check-hygiene.sh` and gitleaks catch some mistakes, not all of
these. `.gitignore` does not untrack files or erase history. If you find a
possible leak, report its location without repeating the value; do not
rewrite public history or change credentials without explicit approval.

- Secrets: tokens, passwords, API keys, private keys, `.env` files,
  webhook URLs with tokens, private signing material. A test key that must
  be committed is named `*-TEST-ONLY*`.
- Private operational details: actual key locations, key protection status,
  backup locations, recovery procedures and machine-specific signing notes.
  Document generic commands with placeholders. Public verification keys and
  key IDs are intended to be public; private signing keys never are.
- Personal or machine data: personal email addresses, home and temp paths
  (`/home/<user>`, worktree and agent temp dirs), real usernames, hostnames,
  public or internal IPs, MAC addresses and serial numbers. Use `~`,
  `/home/<user>`, `example.com`, `192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, `2001:db8::/32`.
- Malware or live samples, anywhere. Generate test artifacts at runtime.
- Third-party rules or IOC lists without a license check recorded in that
  directory's README (ADR-0009).
- Build output, logs, databases, quarantine, packet captures, VM images.
