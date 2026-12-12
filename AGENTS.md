# AGENTS.md

Entry point for every agent (and human) working in this repository. Read it in
full at the start of every session. It is the map of the project: where things
are, where new things go, how work is tracked, and how work is merged.

## 1. The project in one paragraph

A real-time endpoint protection agent for Linux (working name `antimalware`).
It watches processes, files, network activity, logins and kernel changes,
detects malicious behavior while it is happening, and stops it when it is
confident. It runs headless on servers (daemon + CLI), works fully offline on a
single machine, and can report to one self-hosted fleet server so many machines
are reviewed in one place. Linux first; macOS and Windows later. The full plan
is [docs/PLAN.md](docs/PLAN.md).

Current phase and next tasks: top of
[docs/progress/TRACKER.md](docs/progress/TRACKER.md).

## 2. Session start checklist

1. Read this file.
2. Read `docs/progress/TRACKER.md`: current phase, `[~]` in-progress items,
   `[!]` blocked items.
3. Read the newest two or three entries of `docs/progress/LOG.md` (handoff notes).
4. Read `docs/progress/OPEN-QUESTIONS.md`. Do not answer an open question
   yourself. Ask the owner, or work around it.
5. Read the docs for the area you will touch: `docs/architecture/`,
   `docs/decisions/`, `docs/research/`.
6. Create your worktree (section 6) before you edit anything.

## 3. Repository map

```text
.
├── AGENTS.md                 this file: map and rules
├── CLAUDE.md                 pointer to this file
├── README.md                 public overview
├── CONTRIBUTING.md           human contributor guide (same workflow)
├── .gitignore
├── crates/                   Rust workspace members (not scaffolded yet, P0-04)
│   ├── common/               event schema types, config, ids, errors
│   ├── sensor-linux/         userspace Linux sensors: eBPF loader, fanotify, netlink, procfs
│   ├── sensor-linux-ebpf/    kernel-side eBPF programs (aya-ebpf, GPL-compatible license)
│   ├── engine/               detection: process tree, rules, IOC, YARA-X, FIM, scoring
│   ├── response/             actions: kill, suspend, quarantine, block, isolate
│   ├── store/                local SQLite store: events, alerts, FIM baseline, quarantine index
│   ├── agent/                daemon binary: sensors -> engine -> response -> store -> uplink
│   ├── ctl/                  admin CLI, talks to the agent over a unix socket
│   └── server/               fleet server binary: ingest, API, dashboard host
├── proto/                    protobuf contracts: agent <-> server, ctl <-> agent
├── rules/                    detection content (data, not code)
│   ├── behavior/             YAML behavior rules
│   ├── yara/                 YARA rules
│   ├── ioc/                  hash / IP / domain lists, with source and license
│   └── fim/                  sensitive-path watchlists
├── web/                      fleet dashboard (TypeScript), phase P6
├── packaging/                systemd units, deb/rpm, installer, default config
├── tests/
│   ├── integration/          cross-crate and privileged tests, run in VMs
│   └── scenarios/            benign attack emulations mapped to MITRE ATT&CK
├── scripts/                  dev tooling (hygiene check, VM helpers)
└── docs/
    ├── README.md             docs index
    ├── PLAN.md               master plan: scope, features, phases, budgets
    ├── architecture/         how it works (design docs per area)
    ├── decisions/            ADRs: why it works that way
    ├── research/             dated research notes with sources
    └── progress/             TRACKER.md, LOG.md, OPEN-QUESTIONS.md
```

Planned later, do not create before their phase starts:
`crates/sensor-macos/` (P9) and `crates/sensor-windows/` (P10).

Every directory has a short `README.md` with its purpose and status. Keep it
current when the directory changes.

## 4. Where things go

- **Research** (anything learned from outside the repo): a new file
  `docs/research/YYYY-MM-DD-<topic>.md` using the template in
  `docs/research/README.md`, plus one line in that index. Every external claim
  gets a source URL. Do not silently rewrite old findings; append an
  `Update YYYY-MM-DD` section or write a new note.
- **Decisions** (technology, format, trade-off, workflow rule): a new ADR
  `docs/decisions/NNNN-<title>.md` using the template in
  `docs/decisions/README.md`, plus one line in that index. Never edit an
  accepted ADR's decision; supersede it with a new ADR.
- **Design** of a component: `docs/architecture/<AREA>.md`. Update it in the
  same branch as code that changes the design.
- **Task status**: `docs/progress/TRACKER.md`. This is the only place status lives.
- **Session handoff**: `docs/progress/LOG.md`, newest entry first.
- **Questions for the owner**: `docs/progress/OPEN-QUESTIONS.md`.
- **Work in progress**: a `[~]` marker in TRACKER.md plus your branch. If you
  stop mid-task, commit what you have to your branch with a `wip:` subject
  prefix and say what remains in the tracker note and LOG.md.
- **Scratch files, logs, downloads**: your temp dir. Never in the repo.

## 5. Progress tracking (mandatory)

`docs/progress/TRACKER.md` is the single source of truth for implementation
status. Markers:

- `[ ]` not started
- `[~]` in progress: append `(<branch>, started YYYY-MM-DD)`
- `[x]` done: append `(done YYYY-MM-DD, <branch>)`
- `[!]` blocked: append `(blocked: <reason>)` and add the question to OPEN-QUESTIONS.md
- `[-]` dropped: append `(dropped: <reason>)`

Rules:

1. Before you start a task, change its marker to `[~]`.
2. **As soon as a step is finished and verified, open TRACKER.md and change
   its marker to `[x]` by hand.** Do it right then, not at the end of the
   session. Never batch status updates. Never mark a step done that you did
   not verify.
3. "Done" means: acceptance criteria in the task met, tests pass, docs updated,
   ready to merge. "Code written" is not done.
4. Partly done: keep `[~]` and add a short note on what remains.
5. New work discovered: add a task with the next free ID in the right phase.
   Never renumber or reuse IDs.
6. Update the "Current phase" and "Next up" lines at the top when they change.
7. At session end, add a LOG.md entry (template at the top of LOG.md).
8. Who edits: a solo agent edits TRACKER.md and LOG.md in its own branch.
   Subagents never edit TRACKER.md or LOG.md; they report, and the
   orchestrator marks each task `[x]` right after it merges that subagent's
   branch (section 7).

## 6. Git workflow: one worktree per agent, in temp

- Git tracks everything. Default branch: `main`.
- The main checkout (the repository directory itself) stays clean on `main`.
  Never edit files there. Only merges happen there.
- All work happens in a git worktree under a temp directory, on its own branch.
  Worktree root: your harness's private temp dir if it gives you one, otherwise
  `${TMPDIR:-/tmp}/antimalware-wt/`.
- Branch name: `<type>/<task-id>-<slug>`. Types: `feat`, `fix`, `docs`,
  `chore`, `research`, `refactor`, `test`. Example: `feat/P1-03-exec-events`.

Start:

```sh
# in the main checkout
git status --short                      # must print nothing
WT="${TMPDIR:-/tmp}/antimalware-wt/P1-03-exec-events"
git worktree add -b feat/P1-03-exec-events "$WT" main
cd "$WT"
```

Work:

- Small commits, imperative subject, task ID first:
  `P1-03: emit exec events from sched_process_exec`.
- Stage explicit paths. No blind `git add -A`.
- Commit often. Temp directories are wiped on reboot; uncommitted work is lost.
- Run the hygiene check (section 8) before every commit.

Finish (solo agent, after checks pass and TRACKER.md is updated in the branch):

```sh
# in the main checkout
git merge --no-ff feat/P1-03-exec-events
git worktree remove "$WT"
git branch -d feat/P1-03-exec-events
git worktree prune
```

Never: commit directly to `main`, force-push, rewrite pushed history, skip
hooks (`--no-verify`), or change git config on someone's machine.

## 7. Multi-agent orchestration

The main agent (orchestrator) plans, delegates, reviews and merges.
Subagents implement. Every agent, main or sub, works in its own worktree.

Orchestrator:

1. Create your own worktree and branch from `main` (section 6). This is the
   integration branch for the session.
2. Split the work into tasks with **non-overlapping file ownership**.
3. For each subagent, create its worktree and branch from your integration
   branch:
   `git worktree add -b <type>/<task-id>-<slug> "$WT_ROOT/<task-id>-<slug>" <integration-branch>`.
4. Give each subagent a self-contained brief: absolute worktree path, branch,
   task IDs, owned files, acceptance criteria, how to verify, and the report
   format below. Mark its tasks `[~]` in TRACKER.md on your branch.
5. When a subagent reports: review `git diff <integration-branch>...<sub-branch>`,
   merge with `git merge --no-ff <sub-branch>`, run the checks, then
   **immediately mark its tasks `[x]` in TRACKER.md and commit**. One merge,
   one tracker update. Do not wait for the other subagents.
6. Resolve conflicts yourself. If a subagent branch is badly stale or wrong,
   send it back with specific fixes instead of patching blindly.
7. When all work is merged: add the LOG.md entry, merge the integration branch
   into `main` from the main checkout, then remove every worktree and branch
   of the session.

Subagent:

- Work only inside the worktree you were given. Edit only the files you own.
  Need another file changed? Ask the orchestrator.
- Commit on your branch. Do not merge, push, or rebase other branches.
- Do not edit TRACKER.md or LOG.md.
- Research you do goes into a new `docs/research/` note in your branch.
- Final report to the orchestrator:
  - branch and final commit hash
  - files changed
  - verification: exact commands run and their results
  - what is unfinished or risky
  - new tasks discovered (title + suggested phase)
  - open questions for the owner

## 8. Open-source hygiene (every commit)

This repository will be published. Every commit must be safe to publish.

Never commit:

- Secrets: tokens, passwords, API keys, private keys, certificates with keys,
  `.env` files, enrollment tokens, signing keys.
- Machine-specific data: absolute paths from a dev machine
  (`/home/<name>/...`, `/Users/<name>/...`, `C:\Users\<name>\...`), real
  usernames, hostnames, internal IPs, MAC addresses, serial numbers.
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

Before every commit (no output means clean):

```sh
git diff --cached -U0 | grep -nE '/home/[a-z_][a-z0-9_-]*/|/Users/[A-Za-z]|[A-Za-z]:\\Users\\[A-Za-z]|BEGIN [A-Z ]*PRIVATE KEY|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}'
```

Also read your diff for hostnames, internal IPs and usernames; the pattern
cannot catch those. A script, pre-commit hook and CI secret scan replace this
command in P0-05 and P0-06.

## 9. Engineering rules

- **Languages** (ADR-0001): Rust (stable) for all userspace code; Rust
  (`aya-ebpf`) for kernel-side eBPF programs (ADR-0002); protobuf for wire
  contracts; TypeScript for the web dashboard; Swift for the macOS sensor
  later. POSIX shell only for small dev scripts. Another language needs an ADR.
- **Dependencies**: prefer std and crates already in use. A new crate must be
  maintained and license-compatible; say why in the commit or PR.
- **`unsafe`**: only at FFI and eBPF boundaries, each block with a
  `// SAFETY:` comment.
- **Untrusted input**: scanned files, packets, `/proc` contents, event
  payloads, rule files and server messages are hostile. Bound sizes, set
  timeouts, never panic on bad input. Parsers get fuzz targets (P7-03).
- **Performance**: no unbounded queues; drop and count instead. Filter in the
  kernel where possible. Every sensor ships with a measured overhead number
  against the budgets in `docs/PLAN.md`.
- **Response safety** (ADR-0006): default mode is audit (detect only).
  Enforcement code always checks allowlists and the critical-process guard,
  supports dry-run, and has tests. Never ship a rule that auto-kills by default.
- **Testing**: unit tests per crate. Anything needing root, eBPF or
  enforcement runs in a disposable VM, never on a workstation with real
  enforcement on.
- **Docs**: update the component README and the architecture doc in the same
  branch as the code.

## 10. Commands

No code exists yet. When the Cargo workspace lands (P0-04), replace this
section with the exact build, test, lint and run commands (P0-09).

## 11. Keeping this file current

- Update the repository map when a directory is added, moved or removed.
- Keep this file under about 300 lines; move detail into `docs/`.
- A change to the workflow rules in sections 5 to 8 needs an ADR.
