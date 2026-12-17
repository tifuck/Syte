# AGENTS.md

Entry point for every agent (and human) working in this repository. Read it in
full at the start of every session. It is the map of the project: where things
are, where new things go, how work is tracked, and how work is merged.

## 1. The project in one paragraph

A real-time endpoint protection client for Linux (working name `antimalware`).
It runs on the machine it protects, desktop or headless server, as a daemon
with a CLI. It watches processes, files, network activity, logins and kernel
changes, detects malicious behavior while it is happening, and stops it when it
is confident. Everything runs and stays on the host; alerts go to local logs
and, if configured, to webhooks, email or desktop notifications. A central
multi-host server is out of scope (ADR-0007). Linux and Linux CLI first; Windows next; macOS after. Full plan: [docs/PLAN.md](docs/PLAN.md).

## 2. Session start checklist

1. Read this file.
2. Go to the main checkout (section 6) and read `docs/progress/TRACKER.md`
   **there**. Only the main checkout has the live progress state; a worktree's
   copy is as old as its branch.
3. Read the task file of every `[~]` task (`docs/progress/tasks/<ID>.md`):
   who owns what, and which tasks are `paused` and open for pickup.
4. Read `docs/progress/OPEN-QUESTIONS.md`. Do not answer an open question
   yourself. Ask the owner, or work around it.
5. Pick or receive a task. Read the docs for its area (`docs/architecture/`,
   `docs/decisions/`, `docs/research/`) so you can plan its steps.
6. Claim it (section 5.4) before you write code or create a branch.

## 3. Repository map

```text
.
├── AGENTS.md, CLAUDE.md      this file (map and rules); pointer to it
├── README.md, CONTRIBUTING.md  public overview; human contributor guide (same workflow)
├── LICENSE-{MIT,APACHE}, SECURITY.md, CODE_OF_CONDUCT.md  MIT OR Apache-2.0 (ADR-0009); vulnerability reporting; conduct rules
├── .gitignore; .github/workflows/, deny.toml  CI and dependency policy (arriving with P0.2.3)
├── Cargo.toml, Cargo.lock    Rust workspace manifest (members, shared lints); lockfile
├── rust-toolchain.toml       pinned toolchain; rustfmt.toml, clippy.toml: format, lint config
├── crates/                   Rust workspace members
│   ├── common/               event schema, IPC messages, config types, ids, errors
│   ├── trusted-files/        Unix files the agent trusts: the agent.toml reader for agent and ctl
│   ├── sensor-linux/         userspace Linux sensors: eBPF loader, fanotify, netlink, procfs
│   ├── sensor-linux-ebpf/    kernel-side eBPF programs (aya-ebpf; MIT OR GPL-2.0-only, own LICENSE-*)
│   ├── engine/               detection: process tree, rules, IOC, YARA-X, FIM, scoring
│   ├── response/             actions: kill, suspend, quarantine, block, isolate
│   ├── store/                local SQLite store: alerts, FIM baseline, first-seen, scan history, quarantine, allowlists, action audit
│   ├── agent/                daemon binary: sensors -> engine -> response -> store -> outputs
│   ├── ctl/                  admin CLI, talks to the agent over a unix socket
│   ├── desktop/              unprivileged GTK/WebKit window, read-only ctl bridge
│   └── alert-ack/            proposed desktop-only polkit helper for one alert acknowledgement (not installed)
├── rules/                    detection content (data, not code)
│   ├── behavior/             YAML behavior rules
│   ├── yara/                 YARA rules
│   ├── ioc/                  hash / IP / domain lists, with source and license
│   └── fim/                  sensitive-path watchlists
├── packaging/                systemd unit, deb/rpm, installer, default config
├── tests/
│   ├── integration/          cross-crate and privileged tests, run in VMs
│   └── scenarios/            benign attack emulations mapped to MITRE ATT&CK
├── scripts/                  dev tooling (hygiene check, progress helper)
└── docs/
    ├── README.md             docs index
    ├── PLAN.md               master plan: scope, features, phases, budgets
    ├── architecture/         how it works (design docs per area)
    ├── decisions/            ADRs: why it works that way
    ├── design/               brand, logo, desktop app design spec, mockup, screenshots
    ├── research/             dated research notes with sources
    └── progress/             live progress, changed only on main (section 5)
        ├── TRACKER.md        index: phases, sub-phases, tasks, status markers
        ├── tasks/            one file per started task: state, steps, log, handoff
        └── OPEN-QUESTIONS.md decisions the owner must make
```

Planned later, do not create before their phase starts:
`crates/sensor-windows/` (P8) and `crates/sensor-macos/` (P9). Every directory
has a short `README.md` with its purpose and status. Keep it current when the
directory changes.

## 4. Where things go

- **Task status**: `docs/progress/TRACKER.md` (index) and
  `docs/progress/tasks/<ID>.md` (live detail). Nowhere else.
- **Work in progress**: your task file (steps, log, handoff) plus the commits
  on your branch. If it is not in one of those two places, it does not exist
  for the next agent.
- **Research** (anything learned from outside the repo): a new file
  `docs/research/YYYY-MM-DD-<topic>.md` using the template in
  `docs/research/README.md`, plus one line in that index. Every external claim
  gets a source URL. Do not silently rewrite old findings; append an
  `Update YYYY-MM-DD` section or write a new note.
- **Decisions** (technology, format, trade-off, workflow rule): a new ADR
  `docs/decisions/NNNN-<title>.md` using the template in
  `docs/decisions/README.md`, plus one line in that index. Never change an
  accepted ADR's decision; supersede it with a new ADR.
- **Design** of a component: `docs/architecture/<AREA>.md`. Update it in the
  same branch as code that changes the design.
- **Questions for the owner**: `docs/progress/OPEN-QUESTIONS.md`.
- **Scratch files, logs, downloads**: your temp dir. Never in the repo.
- **History**: `git log --oneline -- docs/progress` shows every progress event
  in order; `git log --invert-grep --grep='^progress:'` hides them.

## 5. Progress tracking (mandatory)

### 5.1 Structure

- **Phase** `P3` (Detection engine) contains **sub-phases** `P3.2` (Alerts),
  which contain **tasks** `P3.2.1`. Tasks are the unit of claiming, branching
  and merging. IDs are permanent; never renumber or reuse them.
- A task is small: one agent session, 3 to 8 **steps**. The steps live in the
  task file and are ticked one by one. A task that turns out bigger is split
  into new tasks before more work is done.
- `TRACKER.md` is the index. Markers: `[ ]` open; `[~]` started, the task
  file says `active` (owned) or `paused` (open for pickup); `[x]` done,
  merged to `main`; `[!]` blocked and `[-]` dropped, reason in parentheses.
- `tasks/<ID>.md` exists for every started task (template:
  `tasks/_TEMPLATE.md`). It holds state, owner, branch, step checklist with
  commit hashes, where things live, a timestamped log and a handoff note. It
  stays after the task is done, as history.
- Available work: `[ ]` tasks whose `Needs` are all `[x]`, and `[~]` tasks
  whose task file says `paused`.

### 5.2 Rules

1. **Progress is live.** Update the progress files the moment something
   happens: claim, every finished step, blocked, paused, done, new task found.
   Never batch updates, never leave them for the end of the session, never
   wait for a merge, a review or another agent.
2. **Progress files change only on `main`**, in the main checkout, each update
   committed right away (5.3). Never edit `docs/progress/` in a branch or
   worktree. This is what makes a claim or a finished step visible to every
   other agent within seconds.
3. **One writer per task file**: its owner. TRACKER.md lines change at claim,
   block, unblock and done, and when tasks are added.
4. **Claim before work.** No code, no branch, no worktree for a task that is
   not claimed by you. Never start a second branch for a claimed task.
5. **Tick only verified, committed work.** A ticked step names the commit on
   the branch that completed it.
6. **Outside contributors** (once the repository is public) never edit
   `docs/progress/`; a maintainer claims and tracks their task (ADR-0014).

### 5.3 Progress commit

Every write in the main checkout, progress commits and merges, goes through
`scripts/progress.sh` (ADR-0018), run from your worktree or the main
checkout. It works there under one lock: it re-reads the files, edits exact
lines, runs the hygiene check, commits only the files it changed
(`git commit -- <paths>`) and verifies the commit. Below, `progress.sh` means:

```sh
MAIN="$(git worktree list --porcelain | head -n 1 | cut -d' ' -f2-)"
export PROGRESS_AGENT="subagent:<label>"     # your label for log lines
sh "$MAIN/scripts/progress.sh" step P2.2.1 2 abc1234
sh "$MAIN/scripts/progress.sh" help          # every command and option
```

- A log-only note: `progress.sh log <ID> "<text>"`. Any other edit (new
  tracker tasks, blocked, unblocked, OPEN-QUESTIONS.md): re-read the file in
  the main checkout, edit it, and right away run
  `progress.sh commit "progress: <what>" <paths>` (only paths under
  `docs/progress/`).
- A refused command or a failed check commits nothing and undoes its edits;
  read its message. A lock timeout means another run is slow: retry.
- Fallback only when the script cannot run (say why in your log): re-read,
  make exact-line edits, `git add` new files,
  `sh scripts/check-hygiene.sh --progress`, then
  `git commit -m "progress: <ID> <event>" -- <paths>` naming only the files
  you changed. On an `index.lock` error, wait 2 seconds and retry.
- Never run `git stash`, `git reset --hard`, `git checkout -- .` or
  `git clean` in the main checkout: other agents may have edits in flight there.

### 5.4 Procedures

**Claim**
1. In the main checkout, read TRACKER.md and choose an available task.
2. `progress.sh claim <ID> --title "<title>" --branch <type>/<ID>-<slug>
   --step "<step>" ... <goal.md`: the goal with acceptance criteria on
   stdin, 2 to 7 steps (it adds "Merged to main" as the last), `--owner` if
   the owner is not you. It marks the line `[~]` with the task link, creates
   `tasks/<ID>.md` from the template (state `active`) and commits
   `progress: <ID> claim`. It refuses a task that is not `[ ]`, has a task
   file, or waits on a `Needs` task that is not `[x]`: choose another.
3. Create your worktree and branch (section 6).

**Step done**
1. Commit the work on your branch.
2. Right away: `progress.sh step <ID> <n> <commit>`. It ticks step n with
   the short hash, marks the next step `[~]`, sets `Last update`, logs and
   commits. The commit must be on the task branch.

**New work or oversight found**: add a `[ ]` task to TRACKER.md with the next
free number in the right sub-phase (or a new sub-phase if needed) and its
`Needs`, then `progress.sh commit` right away. If the gap changes scope or
needs a product choice, add it to OPEN-QUESTIONS.md instead of guessing. If
your own task is bigger than planned, split it: add tasks, note it in your log.

**Blocked**: task file state `blocked` with the reason; TRACKER marker `[!]`
with `(blocked: <reason>)`; owner questions go to OPEN-QUESTIONS.md.
`progress.sh commit`. When unblocked: back to `[~]` and `active`.

**Pause** (stopping before done, for any reason):
1. Commit everything on your branch (`wip:` subject prefix if incomplete).
   Nothing may stay uncommitted.
2. `progress.sh pause <ID> <handoff.md`: the Handoff on stdin (exact state,
   the next action, known traps); it sets state `paused`, owner `none`, a
   log line, and commits `progress: <ID> paused`.
3. Remove your worktree. The branch is the record.

**Pick up a paused task**: `progress.sh claim <ID>` sets owner and state
`active` and logs "picked up". Then `git worktree add "$WT" <existing-branch>`
(no `-b`). Read the Handoff, `git log main..<branch>` and
`git diff main...<branch>` before you continue. Continue on that branch;
never restart from scratch.

**Take over a stale task**: an `active` task whose `Last update` is older than
24 hours counts as paused. Set the owner, log "taken over from <owner>, stale
since <time>", and `progress.sh commit`. If `git worktree add` says the
branch is in use by another worktree: if that path still exists and
`git -C <path> status --short` shows changes, commit them there as
`wip: salvage uncommitted work` first; if the path is gone, run
`git worktree prune` and retry.

**Finish**
1. All steps except the last are ticked; checks and the hygiene check
   (section 8) pass on the branch.
2. `progress.sh merge <ID>`. Under the lock it checks the steps, that
   `git diff --name-only main...<branch> -- docs/progress` is empty and that
   nothing is staged in the main checkout, runs `git merge --no-ff <branch>`,
   then ticks "Merged to main" with the merge commit hash, sets state `done`,
   turns TRACKER `[~]` into `[x]` with `(done YYYY-MM-DD)`, logs and
   commits. On conflict it runs `git merge --abort`: merge `main` into your
   branch inside your worktree, fix, re-test, retry. If the merge succeeded
   but marking done failed, fix the cause and run
   `progress.sh done <ID> <merge-commit>`.
3. If this ends a phase, update the "Current phase" line (`progress.sh commit`).
4. `git worktree remove "$WT"` and `git branch -d <branch>`.

### 5.5 Session end

- Every task you own is `done`, or `paused` with a Handoff.
- No uncommitted changes in your worktrees; none of your edits left
  uncommitted under `docs/progress/` in the main checkout.

## 6. Git workflow: one worktree per task, in temp

- Git tracks everything. Default branch: `main`.
- The **main checkout** is the repository directory itself, the first entry
  of `git worktree list`. It is used for exactly two things: progress commits
  (5.3) and merges (5.4 Finish), both through `scripts/progress.sh`. Never
  edit code or docs there.
- All other work happens in a git worktree under a temp directory, on the
  task's own branch. Worktree root: your harness's private temp dir if it
  gives you one, otherwise `${TMPDIR:-/tmp}/antimalware-wt/`.
- Branch name: `<type>/<task-id>-<slug>`. Types: `feat`, `fix`, `docs`,
  `chore`, `research`, `refactor`, `test`. Example: `feat/P1.3.1-exec-events`.

```sh
cd "$MAIN"
WT="${TMPDIR:-/tmp}/antimalware-wt/P1.3.1-exec-events"
git worktree add -b feat/P1.3.1-exec-events "$WT" main
cd "$WT"
```

- Commit subjects start with the task ID:
  `P1.3.1: emit exec events from sched_process_exec`.
- Stage explicit paths. No blind `git add -A`.
- Commit at least at every finished step. Temp directories are wiped on
  reboot; uncommitted work is lost.
- Never: commit code or docs to `main` directly, force-push, rewrite pushed
  history, skip hooks (`--no-verify`), or change git config.

## 7. Multi-agent orchestration

The orchestrator (main agent) plans, claims, delegates, reviews and merges.
Each subagent owns exactly one task, one branch and one worktree. There is no
integration branch: every task branch merges straight into `main`.

Orchestrator:
1. Choose tasks that can run in parallel: `Needs` all `[x]`, and file sets
   that do not overlap (usually different crates or rule directories).
2. Claim each task (5.4) with
   `--owner "subagent:<label> (orchestrator:<label>)"` and create each
   worktree and branch from `main`.
3. Brief each subagent: main checkout path, worktree path, branch, task ID and
   task file, owned files, acceptance criteria, how to verify, and the
   subagent rules below.
4. When a subagent reports, handle it immediately; do not wait for the
   others. Review `git diff main...<branch>`, run the checks, then Finish
   (5.4, `progress.sh merge`) for that task. If changes are needed, send
   them back and log it.
5. Add tasks that subagents report as discovered work.
6. Before ending: every claimed task is `done`, or `paused` with a Handoff.

Subagent:
- Work only inside your worktree. Edit only the files you own; need another
  file changed? Ask the orchestrator.
- After every finished step: commit on your branch, then immediately run
  `progress.sh step` for **your own task only** (5.3). Others read your
  progress live; do not wait to report it.
- Use only `step`, `pause`, `log` and `commit` on your own task file.
  Never `claim`, `merge` or `done`, never edit TRACKER.md or other task
  files. The script cannot tell callers apart; keeping to this is on you.
- When all steps except "Merged to main" are ticked,
  `progress.sh log <ID> "ready for merge"` and report to the orchestrator:
  branch and final commit hash; verification (exact commands run and their
  results); what is unfinished or risky; new tasks discovered (title and
  suggested sub-phase); open questions for the owner.

## 8. Open-source hygiene (every commit)

This repository will be published. Every commit must be safe to publish.

Never commit:
- Secrets: tokens, passwords, API keys, private keys, certificates with keys,
  `.env` files, webhook URLs with tokens, signing keys.
- Machine-specific data: absolute paths from a dev machine
  (`/home/<name>/...`, `/Users/<name>/...`, `C:\Users\<name>\...`), worktree
  paths, real usernames, hostnames, internal IPs, MAC addresses, serial numbers.
- Malware. No live samples anywhere in the repo, its history, or CI.
  Generate test artifacts (EICAR-style strings, fake keys) at test runtime,
  or use the benign emulations in `tests/scenarios/`.
- Third-party content (rules, IOC lists, signatures) without a license check.
  Record source URL and license in that directory's README.
- Build output, logs, local databases, quarantine directories, packet captures.

Use placeholders: `~`, `/home/<user>`, `example.com`, the documentation IP
ranges `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`.
A test key or certificate that must be committed is named `*-TEST-ONLY*` and
is never used outside tests.

Before every commit, run `sh scripts/check-hygiene.sh` with your changes
staged (exit 0 means clean). It scans staged and untracked files for
dev-machine paths, private keys, tokens and chat webhook URLs, and fails when
a branch changes `docs/progress/` (section 5.2). Details and the opt-in
pre-commit hook: `scripts/README.md`.

Progress commits use `--` paths instead of the index; `scripts/progress.sh`
runs `sh scripts/check-hygiene.sh --progress` before each. Also read your diff
for hostnames, internal IPs and usernames; the patterns cannot catch those.

## 9. Engineering rules

- **Languages** (ADR-0001, ADR-0007): Rust (stable) for all userspace code;
  Rust (`aya-ebpf`) for kernel-side eBPF programs (ADR-0002), with small C
  shims only for CO-RE kernel-struct reads (ADR-0010); Swift for the
  macOS sensor (P9). POSIX shell only for small dev scripts. Another
  language needs an ADR.
- **Dependencies**: prefer std and crates already in use. A new crate must be
  maintained and on the ADR-0009 license allowlist; say why in the commit.
- **Licenses** (ADR-0009): `MIT OR Apache-2.0`; `crates/sensor-linux-ebpf`
  is `MIT OR GPL-2.0-only`. Third-party detection content follows the
  ADR-0009 content policy.
- **Platforms** (ADR-0011): kernel 5.14+ with BTF on supported distributions;
  systemd required.
- **`unsafe`**: only at FFI and eBPF boundaries, each block with a
  `// SAFETY:` comment.
- **Untrusted input**: scanned files, packets, `/proc` contents, event
  payloads, rule files and control-socket messages are hostile. Bound sizes,
  set timeouts, never panic on bad input. Parsers get fuzz targets (P6.3.1).
- **Performance**: no unbounded queues; drop and count instead. Filter in the
  kernel where possible. Every sensor ships with a measured overhead number
  against the budgets in `docs/PLAN.md`.
- **Response safety** (ADR-0006): default mode is audit (detect only).
  Enforcement code always checks allowlists and the critical-process guard,
  supports dry-run, and has tests. Never ship a rule that auto-kills by default.
- **Testing**: unit tests per crate. Anything needing root, eBPF or enforcement
  runs in a disposable VM, never on a workstation with real enforcement on.
- **Docs**: update the component README and the architecture doc in the same
  branch as the code.

## 10. Commands

Run from the worktree root, in one shell. `rust-toolchain.toml` pins the
toolchain; cargo may need `$HOME/.cargo/bin` on PATH. Worktrees sit in a temp
dir that is often RAM-backed (tmpfs), wiped on reboot and shared by parallel
agents, so each worktree builds into its own directory on disk, outside the
repo: no build output in RAM or the repo, no lock waits on a shared target dir.

```sh
export PATH="$HOME/.cargo/bin:$PATH"
export CARGO_TARGET_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/antimalware/target/$(basename "$(git rev-parse --show-toplevel)")"
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --workspace --locked
cargo test --workspace --locked
sh scripts/check-hygiene.sh               # with changes staged (section 8)
sh scripts/tests/check-hygiene-test.sh    # tests of scripts/
sh scripts/tests/progress-test.sh
cargo run --locked -p antimalware-agent -- --config <file>  # see crates/agent/README.md
cargo run --locked -p antimalware-ctl -- --socket <path> status  # crates/ctl/README.md
```

`--workspace` includes the eBPF crate, which plain `cargo build` skips (not a
default member). Privileged tests run only in VMs (`tests/README.md`). Before
removing a worktree, run `rm -rf "$CARGO_TARGET_DIR"` in the same shell.

## 11. Keeping this file current

- Update the repository map when a directory is added, moved or removed.
- Keep this file under about 400 lines; move detail into `docs/`.
- A change to the rules in sections 5 to 8 needs an ADR.
