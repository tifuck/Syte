# scripts

POSIX shell tools for repository hygiene, release preparation, disposable VM
tests, building the eBPF object and refreshing third-party scan content. See `crates/sensor-linux-ebpf/README.md`
for eBPF prerequisites.

## Optional release

Merging a normal PR does **not** release Syte. Finish CI, resolve conflicts,
merge and clean up the branch first. If the version was unchanged, report it
and ask whether to bump it. A bump alone is not a release.

From a clean, current `main` at the repository root, with Git, Cargo, Linux
coreutils and an authenticated GitHub CLI (`gh`) with push, PR, merge and
Actions read access to `tifuck/Syte`, use one of the commands below. Both
Git identities must use GitHub noreply addresses: the script makes every
commit locally, including the merge, and never lets GitHub create one.

```sh
sh scripts/release.sh --dry-run      # local plan only
sh scripts/release.sh --bump-only    # confirm a version-only PR
sh scripts/release.sh                # confirm preparation of a draft
```

These are alternatives, not three required steps. Without a version, the
script asks for confirmation and defaults to **no**. It suggests the next
patch if the workspace version already has a local tag, otherwise the current
untagged version. Bump-only always suggests a new patch. Fetch tags first
if the local clone is missing them. An explicit `X.Y.Z` argument instead of
the prompt authorizes that exact version; for example,
`sh scripts/release.sh --bump-only X.Y.Z` merges only a version PR. Use
`--dry-run` with any choice to preview it without contacting GitHub.

For a new version, the script prepares `Cargo.toml` and `Cargo.lock` in a
separate worktree, checks the diff and hygiene, pushes `chore/release-vX.Y.Z`,
opens a PR and waits for CI. It merges the checked head into `main` locally,
pushes the merge, confirms GitHub reports the PR merged and removes the
version branch and worktree. If `main` moved or the push is rejected, it
stops and keeps the branch. With
`--bump-only` it stops here.

If `rules/pack.manifest` differs from the nearest reachable `v*` tag and
its `#min_agent` is not the target version, `--bump-only` warns. Draft
preparation refuses the mismatch, even with `--dry-run`. The script does
**not** open a second PR. After the version bump, raise `#min_agent` and
refresh the installer and bundle pins in a separate PR
[as described](../rules/README.md#pack-manifest). In that same PR, update
`copy_pack` in `tests/integration/visibility-files.py` to expect the new
`#min_agent` value. Merge it before drafting.

For a draft, the script waits for CI on the exact `main` commit, pushes an
annotated `vX.Y.Z` tag, waits for `release.yml` and prints the draft URL.
If `main` already has the requested untagged version, it skips the bump PR.
This releases the contents of that `main` commit, not just the last PR.
Review the draft. On the signing machine, use the command printed by the
script, substituting the actual tag:

```sh
sh packaging/sign-release.sh --publish vX.Y.Z
```

The [maintainer signing step](../packaging/README.md#github-releases-and-offline-signing)
checks the assets, signs `release-manifest.txt`, verifies the signature and
publishes with `--publish`. The manifest covers both whole bundles including
the packaged rules, not a separate pack update. Keep signing keys and
passphrases out of CI.

### If preparation stops

- Before merge, fix failing checks or conflicts on the existing branch and
  finish the [PR handoff](../AGENTS.md#github-workflow-and-handoff). Keep
  required reviews and queued merges intact. Resolve competing version bumps
  deliberately. Do not open another PR for the same version.
- After merge but before tagging, verify the updated `main` commit and rerun
  with its explicit version. If a tag push failed, inspect the local tag and
  remote refs before pushing that exact tag; never move or replace a tag.
- After tagging, inspect the matching Release run. Retry the failed run or
  dispatch `gh workflow run release.yml -f tag=vX.Y.Z` for the existing tag
  only if the release is not published. A rebuild invalidates any previous
  draft signature. Sign again after a successful build.

## Hygiene check

`check-hygiene.sh` is the gate for what must never be committed (AGENTS.md).
Run it from anywhere in the repository or a worktree, with your changes
staged, and on a branch before opening a pull request:

```sh
sh scripts/check-hygiene.sh             # before every commit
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
- `author-email`, `committer-email`: an email that is not a GitHub noreply
  address (`<id>+<login>@users.noreply.github.com`, or `noreply@github.com`
  for commits GitHub creates). Default mode checks the identity Git would
  commit with, `--range` every commit in the range. Findings name the
  identity or commit, never the address. A PR's merge commit is made after
  its checks, so only the push to `main` sees it.

The old `docs/progress/` tree is retired (ADR-0024). The branch rule permits
removing that tree in full or merging the copy on `main`, but not adding or
editing legacy logs. The `--progress` mode is only used in regression tests.
`docs/status/` is reviewed and scanned like any other documentation.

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
branch rule protects the retired tree as in default mode. `A...B` ignores
changes made only on `A`; `A..B` compares both tips. The `--no-branch-rule`
flag is only for ranges on `main`.

A range scans its net diff: a line added by one commit and removed by a
later one in the same range is not seen. The secret scan in CI covers every
commit.

Each finding prints as `file:line: class`; the matched text is never printed.
Exit status: 0 clean, 1 findings, 2 usage or internal error. The patterns
cannot catch hostnames, IPv6 addresses or usernames: read your diff for those.

## Pre-commit hook (opt-in)

`hooks/pre-commit` runs the hygiene check on every commit. It is not
enabled by default. A human opts in once per clone, from the repository root:

```sh
git config core.hooksPath scripts/hooks
```

Or link it into the hooks directory instead:

```sh
ln -s ../../scripts/hooks/pre-commit "$(git rev-parse --git-common-dir)/hooks/pre-commit"
```

The link works when the common git directory is `.git` in the main checkout.
Agents never change git config; they run the script.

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
  (`${XDG_CACHE_HOME:-$HOME/.cache}/syte-test-vms` by default), kept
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
  serial console in the run directory. This is **not egress isolation**.
  The runner does not set `restrict=on`. Do not use it as-is for
  [isolated network acceptance](../tests/integration/README.md#network-acceptance).
  On exit, failure or a signal it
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

## Scan content refresh

`refresh-scan-content.sh` regenerates the third-party starter IOC list and
YARA files of the default pack (`rules/ioc/eset-linux.ioc.txt`,
`rules/yara/eset-linux.yar`, `rules/yara/reversinglabs-linux.yar`) from
pinned upstream commits. Run it by hand only, with curl and network access;
CI, builds and tests never fetch content:

```sh
sh scripts/refresh-scan-content.sh [--eset COMMIT] [--rl COMMIT]
```

`COMMIT` is a full commit id of the ESET or ReversingLabs repository; the
defaults are the commits the shipped files came from. Then check the
licences again, review the diff and update the pack manifest as
[rules/README.md](../rules/README.md) says. Sources and licence check:
[rules/ioc/](../rules/ioc/README.md), [rules/yara/](../rules/yara/README.md).

## Tests

```sh
sh scripts/tests/check-hygiene-test.sh
sh scripts/tests/progress-test.sh
sh scripts/tests/release-scripts-test.sh
sh scripts/tests/release-handoff-test.sh
sh scripts/tests/vm-test-test.sh
sh scripts/tests/ebpf-build-test.sh
sh scripts/tests/ebpf-object-check-test.sh
sh scripts/tests/exec-sensor-guard-test.sh [<object> <sha256>]
```

Builds throwaway repositories under `mktemp -d`, generates every fake secret
at runtime and checks each pattern class, the untracked and binary handling,
the branch rule (including merges of `main`), `--progress`, `--range`
and the hook.
Prints PASS or FAIL per case and exits 1 on any failure.

`progress-test.sh` uses the retired helper and template under `tests/fixtures/`
only in throwaway repositories. It covers every command and
refusal, a merge conflict, hygiene findings, runs from a linked worktree, the
lock wait and timeout, and 16 parallel `step` and `log` runs plus a merge
followed by `git fsck`. Same output and exit status.

`release-handoff-test.sh` uses real Git and Cargo with disposable local
remotes and a fake `gh`. It checks opt-in behavior, merge and cleanup,
version-only and draft flows, and failures before and after tagging.
`release-scripts-test.sh` covers the separate signing and installer tools.

`vm-test-test.sh` needs no network and no VM: usage errors, the image
table, checksum, signature and pin checks (including cached disks) with
throwaway files and GnuPG keys, free-port selection, guest command quoting,
and whole runs against fake QEMU, ssh and scp (exit status, command and boot
timeouts, cleanup after failure and SIGTERM). Same output and exit status.

`ebpf-build-test.sh` checks `ebpf-build.sh --check-sensor-listing` with
a synthetic listing. Removing `task_struct::start_boottime` from exec,
fork, exit, connect or a TCP caller hook must fail that program even when
the others and a shared shim still have the relocation. TCP namespace reads
are checked per program too. No BPF build or VM needed.

`ebpf-object-check-test.sh` compiles small exec-sensor-shaped objects with
clang's BPF target and runs `ebpf-object-check.sh` on them: a complete one
passes; a ring buffer of the wrong type, a missing map, the fork program in
the wrong section, a readable or evicting TCP association map, a missing
accept program, another license, no CO-RE records, no BTF and a file
that is not ELF fail. Needs clang and GNU readelf; loads nothing.

`exec-sensor-guard-test.sh` runs `cargo check -p syte-agent` (offline,
locked, `CARGO_TARGET_DIR` as set) against the agent's release guard
(`crates/agent/build.rs`): a development build without the exec-sensor
object passes; `require-exec-sensor` without it, with half the variables,
with a wrong digest, absent again after a valid build, or with
`test-hooks` fails; with the verified object and its SHA-256 it passes.
The package-qualified feature form is checked as well.
The object cases require the object and digest. CI passes both from the
same run's nightly build. Same output and exit status.

## CI

`.github/workflows/ci.yml` (P0.2.3) runs once the repository is published
(P0.1.10). Every job runs on `ubuntu-24.04` with a read-only token and no
secrets; the toolchain comes from `rust-toolchain.toml`. Jobs:

- `lint`: `cargo fmt --all --check` and clippy with `-D warnings`.
- `test`: `cargo build` and `cargo test` of the whole workspace, `--locked`.
- `deny`: `cargo deny check` with `deny.toml` (ADR-0009 license allowlist,
  advisories, bans, crates.io only), cargo-deny 0.22.3.
- `hygiene`: `check-hygiene.sh` on the added lines of the change, hygiene,
  legacy progress and offline release tests, and shellcheck on `scripts/`
  with the image's version (blocking).
- `secrets`: gitleaks over every commit of every fetched ref.
- `ebpf`: the host build of the eBPF crate, the offline eBPF check tests,
  and the linked `exec-sensor` object built by `ebpf-build.sh` with the
  pinned nightly, bpf-linker and bpftool of `release.yml` (ADR-0010,
  P0.2.11). Fails on a missing CO-RE record or an object
  `ebpf-object-check.sh` rejects. Only the verified object goes to the
  `vm` job; the digest travels separately as a job output.
- `vm`: the VM runner's offline tests, then QEMU from apt, `/dev/kvm`
  opened with GitHub's documented udev rule, and `vm-test.sh --check` on
  `rocky9` and `fedora` (ADR-0019). It checks the release build guard and
  runs [live-alert.sh](../tests/integration/README.md#live-alertsh) on
  Fedora with the embedded sensor, exercising storage and restart replay.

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
