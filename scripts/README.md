# scripts

Developer tooling: hygiene check (P0.2.2), progress helper (P0.2.6), VM test runner (P0.2.7), eBPF object build (`ebpf-build.sh`, P1.1.1, P1.3.1, P1.3.2; requirements in `crates/sensor-linux-ebpf/README.md`). POSIX sh, shellcheck clean (enforced in CI). No secrets, no machine-specific paths.

Status: hygiene check and its pre-commit hook done (P0.2.2); progress helper
done (P0.2.6); VM test runner done (P0.2.7, x86_64 hosts). See
docs/progress/TRACKER.md.

## Hygiene check

`check-hygiene.sh` is the gate for what must never be committed (AGENTS.md).
Run it from anywhere in the repository or a worktree, with your changes
staged, and on a branch before opening a pull request:

```sh
sh scripts/check-hygiene.sh             # before every commit
sh scripts/check-hygiene.sh --progress  # before a progress commit
sh scripts/check-hygiene.sh --range origin/main...HEAD  # a branch's commits
```

Default mode scans the added lines of the staged diff and the content of
untracked, non-ignored files. Binary files are skipped. Pattern classes:

- `home-path`, `macos-user-path`, `windows-user-path`: dev-machine paths.
  Placeholders such as `/home/<user>` and `~` pass.
- `temp-path`: agent temp dirs under `/tmp/fuse` and worktrees under
  `/tmp/<name>-wt`.
- `private-key`: a PEM private key header.
- `github-token` (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`), `github-pat`,
  `aws-access-key`, `slack-token`, `anthropic-key`, `openai-key`,
  `google-api-key`, `gitlab-token`, `npm-token`, `pypi-token`,
  `bearer-token`.
- `assigned-secret`: `NAME=value` where the name contains `TOKEN`,
  `SECRET`, `PASSWORD`, `PASSWD`, `API_KEY`, `APIKEY` or `ACCESS_KEY` and
  the value is 12 or more characters not starting with `$`, `<` or `{`.
- `discord-webhook`, `slack-webhook`: chat webhook URLs with a token.
- `public-ipv4`, `private-ipv4`: a dotted quad with octets up to 255.
  Allowed: `0.0.0.0/8`, `127.0.0.0/8`, `224.0.0.0/3`, the documentation
  ranges `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`, network
  addresses (last octet 0, or a CIDR with no host bits such as
  `10.0.0.0/8`), and `1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`,
  `9.9.9.9`, `1.2.3.4`. A quad after a letter, digit, `_` or `.`, or with a
  fifth part, is a version, not an address; a bare four-part version is
  flagged.

It also applies the branch rule: on any branch other
than `main` it fails when staged changes or the branch's commits change
`docs/progress/`. A merge of `main` passes when the resulting `docs/progress/`
matches `main`'s. Without a `main` branch the rule is skipped with a note.

`--progress` is for progress commits, which commit with `--` paths instead of
the index. It scans the added lines of `git diff HEAD -- docs/progress`
(staged and unstaged) and skips the untracked scan and the branch rule.

`--range <rev-range>` scans the added lines of a commit range instead of the
staged diff and untracked files. Both ends are required:

- `A...B`: the changes on `B` since its merge base with `A`, which is what a
  pull request from `B` into `A` adds. The intended form.
- `A..B`: the difference from `A` to `B`. If `A` is ahead of the merge base,
  lines that `A` removed and `B` still has count as added. `A` may be a tree:
  `<empty-tree>..B` scans every line of `B`, where `<empty-tree>` is the
  output of `git hash-object -t tree /dev/null` (a first commit has no
  parent to start from).

A single revision, an empty end, an end starting with `-` or one that does
not resolve is a usage error (exit 2, nothing scanned). With a range, the
branch rule fails when the scanned diff changes `docs/progress/`, unless
`B`'s `docs/progress/` matches `A`'s (a branch that merged `A`). With
`A...B` a branch that is only behind `A`'s progress commits passes; with
`A..B` it fails. `--no-branch-rule` (only with `--range`) skips the rule,
for ranges on `main`, where progress commits belong.

A range scans its net diff: a line added by one commit and removed by a
later one in the same range is not seen. The secret scan in CI covers every
commit.

Each finding prints as `file:line: class`; the matched text is never printed.
Exit status: 0 clean, 1 findings, 2 usage or internal error. The patterns
cannot catch hostnames, IPv6 addresses or usernames: read your diff for those.

## Pre-commit hook (opt-in)

`hooks/pre-commit` runs the hygiene check on every commit, including progress
commits with `--` paths. It is not enabled by default. A human opts in once
per clone, from the repository root:

```sh
git config core.hooksPath scripts/hooks
```

Or link it into the hooks directory instead:

```sh
ln -s ../../scripts/hooks/pre-commit "$(git rev-parse --git-common-dir)/hooks/pre-commit"
```

The link works when the common git directory is `.git` in the main checkout.
Agents never change git config (AGENTS.md section 6); they run the script.

## Progress helper

`progress.sh` performs every write in the main checkout: progress commits
and merges (AGENTS.md sections 5 to 7, ADR-0018). Run it from the main
checkout or any worktree; prefer the main checkout's copy:

```sh
MAIN="$(git worktree list --porcelain | head -n 1 | cut -d' ' -f2-)"
export PROGRESS_AGENT="subagent:<label>"
sh "$MAIN/scripts/progress.sh" help
```

Commands:

- `claim <ID> --title <t> --branch <b> --step <s>... [--owner <o>] <goal`:
  claims an open task; 2 to 7 steps, "Merged to main" is added. On a paused
  task, `claim <ID> [--owner <o>]` picks it up.
- `step <ID> <n> <commit>`: ticks step n; the commit must be on the task
  branch and not on `main`.
- `pause <ID> <handoff`: state `paused`, owner `none`, Handoff from stdin.
- `merge <ID>`: `git merge --no-ff` of the task branch, then `done`.
- `done <ID> [<merge-commit>]`: marks a merged task done (recovery).
- `log <ID> <text>`: a log line in the task file.
- `commit <message> <path>...`: commits edits already made under
  `docs/progress/`; the message starts with `progress: `.

How it works:

- It finds the main checkout as the first entry of `git worktree list` and
  works only there, on `main`, with no merge in progress.
- One exclusive `flock(1)` lock (util-linux) on `progress.lock` in the
  main checkout's git directory serializes every run, including a whole
  merge. `PROGRESS_LOCK_TIMEOUT` sets the wait in seconds (default 120);
  on timeout the run fails and changes nothing.
- Inside the lock it re-reads the files and makes exact-line edits. A file
  it edits must have no uncommitted changes. It runs
  `sh scripts/check-hygiene.sh --progress` from the main checkout, commits
  with `git commit -m <subject> -- <paths>` and verifies HEAD's subject,
  its file list and the intended lines.
- On a refusal or a failed check it restores the files it changed from
  copies and commits nothing. It never runs stash, reset, checkout or clean.
- The agent label for log lines comes from `--agent` or `PROGRESS_AGENT`;
  there is no default. Exit status: 0 done, 1 refused or failed, 2 usage.
- `Needs` checks cover task IDs in the tracker line; prose such as "every
  other P6 task" is not checked.

## VM test runner

`vm-test.sh` runs one command as root in a disposable VM of one kernel
matrix entry or installer guest (ADR-0011, ADR-0019) and destroys the VM.
It automates the test VM guide in `tests/README.md`; the guide is the
reference for what it does and the fallback when it cannot run.

```sh
sh scripts/vm-test.sh --list                         # matrix entries
sh scripts/vm-test.sh --check rocky9 -- uname -r     # checks, then a command
sh scripts/vm-test.sh fedora ./target/x/prog -- ./prog --flag
```

- Arguments: `[options] <entry> [<artifact>...] [-- <command> [<arg>...]]`.
  Entries: `rocky9`, `ubuntu2204`, `ubuntu2404`, `debian12`,
  `debian13`, `fedora`, plus `arch` and `centos9` for installer tests.
  The header of the script lists every option and
  its environment variable: cache directory, CPUs, memory, boot and command
  timeouts, accelerator, `--pin`, `--check`, `--keep`.
- Artifacts are copied with `scp -p` into `~tester/artifacts` in the guest;
  nothing from the host is mounted. The command runs there as root through
  `sudo`, stdin closed. Each word after `--` arrives as one argument: the
  runner single-quotes every word and the guest shell only removes those
  quotes. For pipes or redirections pass a shell:
  `-- sh -c 'dmesg | tail -n 5'`.
- Images: a table at the top of the script (image URL, checksum file,
  algorithm, verification mode, key URL and pin) is the only source.
  Images are downloaded once into the cache
  (`${XDG_CACHE_HOME:-$HOME/.cache}/antimalware-test-vms` by default), kept
  read-only under their checksum, and verified on every run against the
  checksum file fetched in that run. Rocky, Ubuntu, Fedora and Arch require
  a good signature from the pinned key (`gpgv`). Debian relies on HTTPS.
  Downloads including retries use `timeout` (120 s for metadata, 1800 s
  for disks, 10 s kill grace) and curl size limits (4 MiB and 4 GiB).
- Installer guests use dated x86_64 builds. Arch signs the dated `.SHA256`
  file; the release key is embedded in the arch-boxes README. CentOS Stream 9
  does not sign its cloud checksum: both the live `.SHA256SUM` and the disk
  must match the repository digest. `--pin` adds a check, never replaces it.
  If a build disappears, refresh the row using the [vendor evidence](../docs/research/2026-12-16-installer-vm-images.md);
  do not fall back to an unsigned moving alias.
- "latest" URLs move. Every run prints a summary line on stderr with the
  entry, kernel release, OS release, image file and checksum, accelerator,
  result and duration; keep it with test results. To repeat a run on an
  exact image, point the table row at the vendor's dated file (for example
  Rocky's `Rocky-9-GenericCloud-Base-9.9-20261112.0.x86_64.qcow2` or a dated
  Ubuntu or Debian directory) and pass `--pin <checksum>`.
- Each run: overlay on the base image, fresh ed25519 key, NoCloud seed
  (xorriso, genisoimage or cloud-localds), user-mode network with only SSH
  forwarded on 127.0.0.1 to a free port (parallel runs do not collide),
  serial console in the run directory. On exit, failure or a signal it
  kills QEMU by the pid in its pidfile, only if that process names the run
  directory, and deletes the run directory. `--keep` leaves the VM up and
  prints how to connect and how to clean up.
- Exit status: the command's; 2 usage, 90 image download or verification,
  91 boot failure or timeout (the console tail is printed), 92 command
  timeout, 93 other runner errors. The summary line's `result=` tells a
  runner failure from a command that exits with the same number.
- Needs: `qemu-system-x86_64`, `qemu-img`, OpenSSH client, `curl`, `gpg`,
  `gpgv`, `flock`, coreutils, and one seed tool. KVM if `/dev/kvm` is
  readable and writable, else TCG (slow). x86_64 hosts only; aarch64 is
  manual for now (`tests/README.md`).

## Tests

```sh
sh scripts/tests/check-hygiene-test.sh
sh scripts/tests/progress-test.sh
sh scripts/tests/vm-test-test.sh
sh scripts/tests/ebpf-build-test.sh
sh scripts/tests/exec-sensor-guard-test.sh [<object> <sha256>]
```

Builds throwaway repositories under `mktemp -d`, generates every fake secret
at runtime and checks each pattern class, the untracked and binary handling,
the branch rule (including merges of `main`), `--progress`, `--range`
and the hook.
Prints PASS or FAIL per case and exits 1 on any failure.

`progress-test.sh` runs the real `progress.sh` in throwaway repositories
with a minimal tracker and the repository's task template: every command and
refusal, a merge conflict, hygiene findings, runs from a linked worktree, the
lock wait and timeout, and 16 parallel `step` and `log` runs plus a merge
followed by `git fsck`. Same output and exit status.

`vm-test-test.sh` needs no network and no VM: usage errors, the image
table, checksum, signature and pin checks (including cached disks) with
throwaway files and GnuPG keys, free-port selection, guest command quoting,
and whole runs against fake QEMU, ssh and scp (exit status, command and boot
timeouts, cleanup after failure and SIGTERM). Same output and exit status.

`ebpf-build-test.sh` checks `ebpf-build.sh --check-sensor-listing` with
a synthetic listing. Removing `task_struct::start_boottime` from exec,
fork or exit must fail that program even when the others and a shared
shim still have the relocation. No BPF build or VM needed.

`exec-sensor-guard-test.sh` runs `cargo check -p antimalware-agent` (offline,
locked, `CARGO_TARGET_DIR` as set) against the agent's release guard
(`crates/agent/build.rs`): a development build without the exec-sensor
object passes; `require-exec-sensor` without it, with half the variables,
with a wrong digest, absent again after a valid build, or with
`test-hooks` fails; with the verified object and its SHA-256 it passes.
The package-qualified feature form is checked as well.
The object cases run only when the object and digest are given. Not in CI
(the object needs the nightly eBPF build). Same output and exit status.

## CI

`.github/workflows/ci.yml` (P0.2.3) runs once the repository is published
(P0.1.10). Every job runs on `ubuntu-24.04` with a read-only token and no
secrets; the toolchain comes from `rust-toolchain.toml`. Jobs:

- `lint`: `cargo fmt --all --check` and clippy with `-D warnings`.
- `test`: `cargo build` and `cargo test` of the whole workspace, `--locked`.
- `deny`: `cargo deny check` with `deny.toml` (ADR-0009 license allowlist,
  advisories, bans, crates.io only), cargo-deny 0.22.3.
- `hygiene`: `check-hygiene.sh` on the added lines of the change, both test
  scripts above, and shellcheck on `scripts/` with the image's version
  (blocking).
- `secrets`: gitleaks over every commit of every fetched ref.
- `ebpf`: clang (ADR-0010) and a build of the eBPF crate, a host placeholder
  until P1.1.1.
- `vm`: the VM runner's offline tests, then QEMU from apt, `/dev/kvm`
  opened with GitHub's documented udev rule, and `vm-test.sh --check` on
  `rocky9` and `fedora` (ADR-0019). Not run yet.

The hygiene job runs the check with `--range`: for a pull request,
`base...head` with the branch rule; for a push to `main`, `before..head`
with `--no-branch-rule`, or the whole tree from the empty tree when there
is no previous commit. It does not see lines that a range adds and removes
again; the secret scan covers every commit.

Run the same checks locally:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --locked
cargo deny check
sh scripts/check-hygiene.sh
shellcheck scripts/*.sh scripts/hooks/pre-commit scripts/tests/*.sh
```

shellcheck runs at its default severity and takes the shell from the
`#!/bin/sh` line. It must print nothing; CI fails otherwise. An intended
construct gets `# shellcheck disable=SCxxxx # <reason>` on the line above
it, never a file-wide disable. The scripts are clean with shellcheck 0.9.0,
the version the `ubuntu-24.04` image ships, and with 0.12.0.
