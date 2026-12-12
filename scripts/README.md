# scripts

Developer tooling: hygiene check (P0.2.2), progress helper (P0.2.6), VM test runner (P0.2.7). POSIX sh, shellcheck clean. No secrets, no machine-specific paths.

Status: hygiene check and its pre-commit hook done (P0.2.2); progress helper
done (P0.2.6). VM test runner not started. See docs/progress/TRACKER.md
(P0.2.7).

## Hygiene check

`check-hygiene.sh` is the gate of AGENTS.md section 8. Run it from anywhere in
the repository or a worktree, with your changes staged:

```sh
sh scripts/check-hygiene.sh             # before every commit
sh scripts/check-hygiene.sh --progress  # before a progress commit
```

Default mode scans the added lines of the staged diff and the content of
untracked, non-ignored files. Binary files are skipped. Pattern classes:

- `home-path`, `macos-user-path`, `windows-user-path`: dev-machine paths.
  Placeholders such as `/home/<user>` and `~` pass.
- `private-key`: a PEM private key header.
- `github-token`, `github-pat`, `aws-access-key`, `slack-token`.
- `discord-webhook`, `slack-webhook`: chat webhook URLs with a token.

It also applies the branch rule (AGENTS.md section 5.2): on any branch other
than `main` it fails when staged changes or the branch's commits change
`docs/progress/`. A merge of `main` passes when the resulting `docs/progress/`
matches `main`'s. Without a `main` branch the rule is skipped with a note.

`--progress` is for progress commits, which commit with `--` paths instead of
the index. It scans the added lines of `git diff HEAD -- docs/progress`
(staged and unstaged) and skips the untracked scan and the branch rule.

Each finding prints as `file:line: class`; the matched text is never printed.
Exit status: 0 clean, 1 findings, 2 usage or internal error. The patterns
cannot catch hostnames, internal IPs or usernames: read your diff for those.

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

## Tests

```sh
sh scripts/tests/check-hygiene-test.sh
sh scripts/tests/progress-test.sh
```

Builds throwaway repositories under `mktemp -d`, generates every fake secret
at runtime and checks each pattern class, the untracked and binary handling,
the branch rule (including merges of `main`), `--progress` and the hook.
Prints PASS or FAIL per case and exits 1 on any failure.

`progress-test.sh` runs the real `progress.sh` in throwaway repositories
with a minimal tracker and the repository's task template: every command and
refusal, a merge conflict, hygiene findings, runs from a linked worktree, the
lock wait and timeout, and 16 parallel `step` and `log` runs plus a merge
followed by `git fsck`. Same output and exit status.

## CI

`.github/workflows/ci.yml` (P0.2.3) runs once the repository is published
(P0.1.10). Every job runs on `ubuntu-24.04` with a read-only token and no
secrets; the toolchain comes from `rust-toolchain.toml`. Jobs:

- `lint`: `cargo fmt --all --check` and clippy with `-D warnings`.
- `test`: `cargo build` and `cargo test` of the whole workspace, `--locked`.
- `deny`: `cargo deny check` with `deny.toml` (ADR-0009 license allowlist,
  advisories, bans, crates.io only), cargo-deny 0.22.3.
- `hygiene`: `check-hygiene.sh` on the added lines of the change, both test
  scripts above, and shellcheck on `scripts/` (report only for now).
- `secrets`: gitleaks over every commit of every fetched ref.
- `ebpf`: clang (ADR-0010) and a build of the eBPF crate, a host placeholder
  until P1.1.1.

The hygiene check scans the staged diff, which is empty in CI. The job moves
`HEAD` back to the base with `git reset --soft` so that the staged diff is
the change under test: for a pull request, the added lines of `base...head`
and the branch rule against the base; for a push to `main`, the added lines
since the commit before the push. It does not see lines that a range adds and
removes again; the secret scan covers every commit.

Run the same checks locally:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --locked
cargo deny check
sh scripts/check-hygiene.sh
```
