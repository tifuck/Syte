# scripts

Developer tooling: hygiene check (P0.2.2), progress helper (P0.2.6), VM test runner (P0.2.7). POSIX sh, shellcheck clean. No secrets, no machine-specific paths.

Status: hygiene check and its pre-commit hook done (P0.2.2). Progress helper
and VM test runner not started. See docs/progress/TRACKER.md (P0.2.6, P0.2.7).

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

## Tests

```sh
sh scripts/tests/check-hygiene-test.sh
```

Builds throwaway repositories under `mktemp -d`, generates every fake secret
at runtime and checks each pattern class, the untracked and binary handling,
the branch rule (including merges of `main`), `--progress` and the hook.
Prints PASS or FAIL per case and exits 1 on any failure.
