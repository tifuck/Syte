# Implementation tracker

Index of all work: phases, sub-phases, tasks. The live state of every started
task (owner, steps done, where things live, handoff) is in its task file,
`tasks/<ID>.md`. Rules and procedures: [AGENTS.md](../../AGENTS.md) section 5.
This file changes only on `main`, through progress commits.

Markers: `[ ]` open · `[~]` started (task file says `active` or `paused`) ·
`[x]` done (merged to main) · `[!]` blocked · `[-]` dropped

Line formats:

- `- [ ] P2.2.1 Title. Needs: P1.3.1.`
- `- [~] P2.2.1 Title. Needs: P1.3.1. → [task](tasks/P2.2.1.md)`
- `- [x] P2.2.1 Title. → [task](tasks/P2.2.1.md) (done YYYY-MM-DD)`
- `- [!] P0.1.3 Title. (blocked: <reason>)`

Available work: `[ ]` tasks whose `Needs` are all `[x]`, and `[~]` tasks whose
task file says `paused`. Tasks and sub-phases may be added or split when
implementation uncovers gaps (AGENTS.md 5.4).

**Current phase:** P0 Foundation

## P0 Foundation

### P0.1 Repository and decisions

- [x] P0.1.1 Repository scaffold: git, AGENTS.md, plan, architecture drafts, research, ADRs, tracker, directory READMEs. → [task](tasks/P0.1.1.md) (done 2026-12-12)
- [x] P0.1.2 Tracking v2 (sub-phases, task files, live progress on main) and client-only scope. → [task](tasks/P0.1.2.md) (done 2026-12-12)
- [!] P0.1.3 Rename the project to Syte (Q1, ADR-0015): replace the working name `antimalware` and `<name>` placeholders in docs, paths and later crate and binary names. From P1.2.6: `ctl`'s usage text hardcodes the socket and config paths. Needs: P0.1.11. (blocked: Q18, name availability check failed)
- [x] P0.1.4 License files per ADR-0009: `LICENSE-MIT` and `LICENSE-APACHE` at the root, `LICENSE-GPL-2.0` in `crates/sensor-linux-ebpf`, README license section; SPDX `license` fields follow in P0.2.1. → [task](tasks/P0.1.4.md) (done 2026-12-12)
- [x] P0.1.5 `SECURITY.md` (GitHub private vulnerability reporting, supported versions, response targets) and `CODE_OF_CONDUCT.md` (Contributor Covenant), before publishing. → [task](tasks/P0.1.5.md) (done 2026-12-12)
- [x] P0.1.6 Refine plan, feature set (base AV + advanced + efficiency, excluding interactive firewall prompts), platform order (Linux, Windows, macOS), and tracker. → [task](tasks/P0.1.6.md) (done 2026-12-12)
- [x] P0.1.7 Apply plan review findings: MVP scope cut, fanotify design fixes, FIM noise, content sources, update security, VM test automation. → [task](tasks/P0.1.7.md) (done 2026-12-12)
- [x] P0.1.8 Apply independent review findings: eBPF CO-RE path, fanotify group design, self-protection mechanism, workflow locking, telemetry gaps, task splits and gating. → [task](tasks/P0.1.8.md) (done 2026-12-12)
- [x] P0.1.9 Record delegated owner decisions (Q2, Q5 to Q15) as ADRs and answers; update plan, docs and tracker. → [task](tasks/P0.1.9.md) (done 2026-12-12)
- [ ] P0.1.10 Publish the repository: public GitHub repository, private vulnerability reporting on, `main` ruleset requiring pull requests with maintainers as bypass actors (ADR-0014), "Reported content" enabled for the code of conduct contact, CI enabled; Q17 confirmed; first-run CI checklist from the P0.2.3 task log (all six jobs green on a push and on a fork pull request, required status checks in the ruleset). Needs: P0.1.3, P0.1.4, P0.1.5, P0.1.12, P0.2.2, P0.2.3.
- [x] P0.1.11 Lock in brand and desktop app design: ADR for the name Syte, the Watcher logo, the Monochrome palette and the Console layout; design spec, logo files, mockup and screenshots in `docs/design/`; plan the desktop app as P10. → [task](tasks/P0.1.11.md) (done 2026-12-12)
- [x] P0.1.12 Trademark and name-availability check for Syte (trademark registers, crates.io, distro package names, domains); research note; supersede ADR-0015's name if it fails. → [task](tasks/P0.1.12.md) (done 2026-12-12)
- [x] P0.1.13 Always-on service and client model (ADR-0016): the agent runs as an installed system service from boot whether or not a client runs; `ctl`, the desktop app and the session helper only connect to it. → [task](tasks/P0.1.13.md) (done 2026-12-12)
- [x] P0.1.14 One install for desktop users (ADR-0017): the single desktop download installs the app, the agent service and the session helper, and starts the service during install. → [task](tasks/P0.1.14.md) (done 2026-12-12)
- [x] P0.1.15 Desktop uninstall asks whether to remove the agent service too (Q16, ADR-0017 note). → [task](tasks/P0.1.15.md) (done 2026-12-12)

### P0.2 Tooling

Finish P0.2.2 and P0.2.6 before agents work in parallel.

- [x] P0.2.1 Cargo workspace skeleton: root `Cargo.toml`, one empty crate per `crates/` directory, `rust-toolchain.toml`, rustfmt and clippy config, SPDX `license` field per ADR-0009 in every manifest. Acceptance: `cargo build` and `cargo test` pass. → [task](tasks/P0.2.1.md) (done 2026-12-12)
- [x] P0.2.2 `scripts/check-hygiene.sh`: AGENTS.md section 8 patterns plus chat webhook URLs (Discord, Slack); checks staged and untracked files; fails when a branch changes `docs/progress/`, except a merge of `main` whose `docs/progress/` matches `main`; plus opt-in pre-commit hook. Acceptance: flags a staged fake private key header, a `/home/<real-name>/` path, a webhook URL and a progress edit on a branch; allows merging `main` into a branch; passes on a clean tree. → [task](tasks/P0.2.2.md) (done 2026-12-12)
- [x] P0.2.3 CI workflow (GitHub Actions, enabled when published): fmt, clippy `-D warnings`, test, `cargo deny` (license allowlist from ADR-0009), secret scan, hygiene script; clang for the eBPF crate (ADR-0010). → [task](tasks/P0.2.3.md) (done 2026-12-12)
- [x] P0.2.4 Test VM guide in `tests/README.md`: disposable VM matrix for the ADR-0011 support range (Rocky 9 as the oldest kernel, Ubuntu 22.04, Ubuntu 24.04, Debian 12, Debian 13, Fedora current), running privileged tests safely. → [task](tasks/P0.2.4.md) (done 2026-12-12)
- [x] P0.2.5 Replace AGENTS.md section 10 with the real build, test, lint and run commands, including where build output goes when worktrees live on a RAM-backed temp dir (per-worktree `CARGO_TARGET_DIR` on disk). → [task](tasks/P0.2.5.md) (done 2026-12-12)
- [x] P0.2.6 `scripts/progress.sh`: claim, step, pause, done and merge subcommands that edit progress files and commit, all serialized by one lock on the main checkout (`flock` on a file in its `.git` directory), with verification; an ADR and AGENTS.md sections 5 and 7 make the script the required path. → [task](tasks/P0.2.6.md) (done 2026-12-12)
- [x] P0.2.7 Automated VM test runner for privileged tests on a kernel matrix (evaluate vmtest, virtme-ng, little-vm-helper; record the choice in an ADR); script in `scripts/`, CI job when published. → [task](tasks/P0.2.7.md) (done 2026-12-12)
- [x] P0.2.8 `check-hygiene.sh --range <rev-range>`: scan the added lines of a commit range with the existing diff scan and apply the branch rule against the range base; replace the `git reset --soft` workaround in the CI hygiene job. → [task](tasks/P0.2.8.md) (done 2026-12-12)
- [x] P0.2.9 Run shellcheck on `scripts/`, fix its findings and make the CI shellcheck step blocking (it has never run; not installed on the dev machine). → [task](tasks/P0.2.9.md) (done 2026-12-12)
- [ ] P0.2.10 Keep pinned CI actions and tool versions current (dependabot for `github-actions` or a documented manual routine; owner choice at publishing). Needs: P0.1.10.
- [ ] P0.2.11 Verify the real linked Linux eBPF object in CI, including toolchain identity and CO-RE records, in addition to the host build. Keep privileged load tests in disposable VMs. Needs: P0.2.3, P1.1.2.
- [x] P0.2.12 Extend the disposable installer test matrix to verified Arch Linux and CentOS Stream guests, retaining existing Ubuntu and signed-image checks. → [task](tasks/P0.2.12.md) (done 2026-12-16)

## P1 Telemetry spike and event pipeline (Linux)

### P1.1 eBPF feasibility

- [x] P1.1.1 Spike: aya program on `sched_process_exec` that reads a `task_struct` field whose offset differs across kernels through CO-RE (C shim, ADR-0010), ring buffer to userspace, in a dev VM. Acceptance: `llvm-objdump -dr` shows CO-RE relocation records; live exec events arrive in userspace. → [task](tasks/P1.1.1.md) (done 2026-12-15)
- [x] P1.1.2 Load the same P1.1.1 object, not rebuilt, with the P0.2.7 runner on the oldest (Rocky 9, ADR-0011) and newest target kernels; research note with results; go/no-go for ADR-0010 (supersede it with libbpf-rs if no-go). Acceptance: the relocated field reads correct values on both kernels. → [task](tasks/P1.1.2.md) (done 2026-12-15)

### P1.2 Data model

- [x] P1.2.1 Event envelope and process key types in `crates/common`. → [task](tasks/P1.2.1.md) (done 2026-12-12)
- [x] P1.2.2 Payload types: process, file, network, auth, kernel, alert. → [task](tasks/P1.2.2.md) (done 2026-12-12)
- [x] P1.2.3 JSON lines encoding with schema version; control-socket message types; update OVERVIEW.md. → [task](tasks/P1.2.3.md) (done 2026-12-12)
- [x] P1.2.4 Platform-neutral core types and boundaries: opaque file id and user id, provenance enum, sensor and response traits, so engine, response and store hold no Linux-only types; update OVERVIEW.md. Also: `as_str` and `ALL` for severity, confidence and category, and a typed accessor for an event's alert payload (the store repeats the names today; from P1.4.5). → [task](tasks/P1.2.4.md) (done 2026-12-12)
- [x] P1.2.5 Split the standard-stream kind `socket` into network and unix sockets in `StdioKind`, the startup snapshot and the rule format, for reverse-shell precision (RULES.md B.2, found in P3.1.1). Also gives `StdioKind`, `Fileless`, `Direction`, `SocketFamily` and `Outcome` the name table (`from_name`, `ALL`) the rule parser maps locally today (from P3.1.2). → [task](tasks/P1.2.5.md) (done 2026-12-13)
- [x] P1.2.6 Protocol additions found by the first server (P1.4.4): an `unavailable` error code, a subscription acknowledgement line so a client knows the live stream started, a rule for id-less error lines beyond `malformed`, a named constant for the default socket path, and an API to encode one event body for several request ids. All additive. From P1.4.6: consider a read-only request that validates the configuration file through the running agent and reports which keys differ (it would expose config error text to the admin group: owner decision). → [task](tasks/P1.2.6.md) (done 2026-12-13)

### P1.3 Process telemetry

- [x] P1.3.1 Exec events with full context (LINUX-SENSORS.md, process sensor). Fixes and documents the clock and resolution of the process-key start time and of `ts_mono_ns` (left open by P1.2.1). Start-time rule is fixed in LINUX-SENSORS.md (P1.3.3): `group_leader->start_boottime` truncated to 10 ms ticks; `ts_mono_ns` uses `CLOCK_BOOTTIME` nanoseconds for Linux exec and agent health events; start keys alone are rounded down. RULES.md B.2: report a has-terminal flag (an absent tty name is ambiguous). From P1.2.5: report stdio as `net_socket`, `unix_socket` or `socket` from the socket's own family. From P1.6.2: use the same clock domain for health alerts and live event timestamps so dedupe and incident windows stay consistent across suspend and resume; test this separately from process-key start ticks. On Rocky 9 and Fedora verify actual production verifier acceptance and live event decoding, including short-lived and non-terminal processes, descriptor-based execution and unfamiliar standard streams. Distinguish kernel-reported misses (if available) from assembly errors and ring drops, and document any unavailable counts. → [task](tasks/P1.3.1.md) (done 2026-12-15)
- [x] P1.3.2 Fork and exit events. → [task](tasks/P1.3.2.md) (done 2026-12-15)
- [x] P1.3.3 Startup snapshot: walk `/proc` to seed the process tree, loaded shared libraries and open sockets. Process keys must match those of live events: same start-time clock and resolution as P1.3.1. → [task](tasks/P1.3.3.md) (done 2026-12-12)
- [x] P1.3.4 Process tree with lineage and exited-process retention. Live events win over snapshot records; a fork or exec for a key that already exited starts a new lifetime (from P1.3.3). Follow RULES.md 6.2: retain the observed fork creator across exec even if the snapshot parent differs (e.g. CLONE_PARENT); test the fallback when no creator is known. Wire the startup walk into the live agent only after confirmed process sensor attachment, with bounded peak walk memory and an idle consumer wakeup; honor initial namespace readiness before the walk and reject stale snapshot resurrection. Keep combined status counters within the wire bound (P1.3.2 full fixture: 118/128); extend the nontruncation test. → [task](tasks/P1.3.4.md) (done 2026-12-16)
- [x] P1.3.5 Standard-stream classification in the startup snapshot: derive `Exec.stdio` from descriptors 0, 1 and 2 (socket, pipe, tty) of running processes, so reverse shells started before the agent are visible (found in P1.3.3). → [task](tasks/P1.3.5.md) (done 2026-12-12)
- [x] P1.3.6 Bounded engine process tree on common payloads (split from P1.3.4): creator-first lineage and latest image, exited retention, key reuse and stale snapshot protection, count and byte caps with loss counters. → [task](tasks/P1.3.6.md) (done 2026-12-15)
- [x] P1.3.7 Restore production process monitoring on the Ubuntu 22.04 stock 5.15 kernel: verify safe exec record bounds, preserve the shared object and ABI, and prove working CLI installation in a disposable guest (found during P5.3.5). → [task](tasks/P1.3.7.md) (done 2026-12-17)

### P1.4 Agent daemon skeleton

- [x] P1.4.1 TOML config: defaults, validation, unknown-key errors. → [task](tasks/P1.4.1.md) (done 2026-12-12)
- [x] P1.4.2 Pipeline: bounded queues, drop counters, logging, clean shutdown. Implements `EventSink` over its queues and drives `Sensor` (P1.2.4): decides stop latency, sensor restart, where events are stamped, and how queue evictions are counted per sensor. → [task](tasks/P1.4.2.md) (done 2026-12-12)
- [ ] P1.4.3 Kernel capability probe (BTF, ring buffer, BPF LSM, fanotify permission events, `FAN_MARK_IGNORE`, `FAN_MARK_EVICTABLE`, `FAN_REPORT_TARGET_FID`, cgroup v2, systemd) and backend selection; missing capabilities recorded for `ctl status`. Initial namespace checks are P1.4.10. Needs: P1.1.2.
- [x] P1.4.4 Control socket with a per-request peer-credential role check (admin group read-only, uid 0 for changes); `ctl status` and `ctl events tail`. Follows the P1.2.3 protocol decisions (OVERVIEW.md, local IPC); maps the store's alert sequence to the opaque list cursor (the protocol lists oldest first, the store newest first); escapes control characters when `ctl` prints text. From P1.4.2: builds `status` from `PipelineStats::snapshot()`, attaches the events tap as a non-blocking `Consumer`; decides the agent's I/O model (threads or an async runtime) in an ADR. → [task](tasks/P1.4.4.md) (done 2026-12-12)
- [x] P1.4.5 Local store: SQLite schema and migrations (root-only files) for alerts with their event context, FIM baseline, first-seen, scan history, quarantine index, allowlists and action audit; the rolling event window stays in memory. → [task](tasks/P1.4.5.md) (done 2026-12-12)
- [x] P1.4.6 Config reload on SIGHUP without dropping sensors; `ctl config check`. States per key whether a change applies on reload or needs a restart (left open by P1.4.1). From P1.4.2: aligns the config-owner rule (the agent accepts its effective uid or root; the config docs say root only) and replaces the SIGHUP log line. From P1.4.4: the `[control]` keys need a restart today. From P1.4.8: add the `pipeline.queue_bytes` row to the configuration table in OVERVIEW.md. From P5.3.1: add `ExecReload` to the unit once reload exists. → [task](tasks/P1.4.6.md) (done 2026-12-13)
- [x] P1.4.7 Client independence (ADR-0016): the agent never waits on a client (bounded per-client buffers, slow subscribers dropped and counted); alerts are stored and sent to outputs with no client connected; `ctl` reports a stopped or unreachable agent with a clear message and exit code; streams reconnect after an agent restart. Acceptance: with `ctl events tail` frozen, the pipeline keeps running; an alert raised with no client connected shows in the next `ctl` call. Decides the slow-subscriber policy: drop items and send `lost`, or end the stream with `too_slow` (both defined in P1.2.3). From P1.4.4: confirms or replaces the implemented slow-subscriber policy (drop newest, one `lost` line, `too_slow` after 30 s full). From P1.2.6: on reconnect compare `boot_id` and `next_event_id` with the last event received to report the exact gap; treat `busy` as reconnect with backoff. From P1.6.3: exercise a real tail reconnect after a daemon restart on the same state directory, using the last safe checkpoint. Verify catch-up through a change made with no client, followed by a distinct live change. Assert no duplicate change positions or silent gaps, and that abandoned streams release their slots. → [task](tasks/P1.4.7.md) (done 2026-12-15)
- [x] P1.4.8 Byte budget for the event queue: a size estimate per event in `crates/common` and a byte bound next to the event-count bound in the agent queue, so a flood of maximal events cannot exceed the memory budget (found in P1.4.2: the queue is bounded by count only; slots alone reach 368 MiB at the maximum capacity). → [task](tasks/P1.4.8.md) (done 2026-12-13)
- [x] P1.4.9 Move the configuration file reader out of the agent library into a small shared place, so `ctl config check` does not link the whole agent (found in P1.4.6: `ctl` depends on the agent crate for the reader); update the OVERVIEW process model lines that still call SIGHUP reserved. → [task](tasks/P1.4.9.md) (done 2026-12-13)
- [x] P1.4.10 Check the initial Linux PID and time namespaces at startup and report readiness honestly in status. Prevent mismatched process keys (P1.3.3) and invalid peer credentials with PID zero (P1.4.4); split from P1.4.3. → [task](tasks/P1.4.10.md) (done 2026-12-15)

### P1.5 Measurement

- [ ] P1.5.1 Overhead benchmark harness (exec, file, connection storm generators); exec and pipeline baseline in a research note (file and network baselines follow their sensors; full pass in P6.4.1). From P1.4.2: measure queue throughput; a batched pop may be needed. From P1.4.8: measure whole-agent RSS under maximal-exec and tiny-argument floods (the queue alone measured 1.25 to 2.2 times its 24 MiB byte budget because allocator overhead is not in the estimate), `try_send` p99 under concurrent senders, and real event size estimates. From P3.1.6: measure agent RSS while loading a pack near its 256 MiB cap against the unit's `MemoryHigh=320M`; the cap may need to drop. From P1.3.2: measure exec loss and fork eviction with the shared lifecycle ring and current queue priorities. From P1.6.4: measure combined match and allowlist fanout and evidence cloning cost before queue admission; use small deterministic operation-count checks before any workload testing. Needs: P1.3.1, P1.4.2.
- [x] P1.5.2 Test adequacy audit of merged crates (`common`, `store`, `sensor-linux`): mutation testing, review of what the tests assert, missing tests added for surviving mutants that matter; research note with the mutation scores and the method, so later crates get the same pass before their phase ends (owner request 2026-12-12). → [task](tasks/P1.5.2.md) (done 2026-12-12)
- [x] P1.5.3 Test adequacy audit of `engine` (rule parser and IOC matching), same method as P1.5.2. Run the tool under a memory cap (`ulimit -v`, see `tests/README.md`): some mutants allocate without bound. → [task](tasks/P1.5.3.md) (done 2026-12-13)
- [x] P1.5.4 Test adequacy audit of `agent` and `ctl`, same method as P1.5.2 (split from P1.5.3 so it does not overlap work in progress in those crates). The P5.3.1 report lists watchdog mutants likely to survive (sensor counter terms, the procfs-unreadable branch, log-only lines). → [task](tasks/P1.5.4.md) (done 2026-12-13)
- [x] P1.5.5 Make agent tests fail fast under wrong behaviour: about 115 agent mutants are detected only because a test hangs until the mutation tool's timeout (found in P1.5.4; a spot run showed 35 timeouts in 193 mutants, including an access-control mutant); give the waiting loops in those tests deadlines with assertions, and investigate the one unexplained flaky watchdog test. Also from P1.4.9: import `Origin` from the trusted-files crate in the two agent test files so the agent's `config_file` re-export can go, and keep one copy of the log escape rule (it exists in the agent logger and in trusted-files). → [task](tasks/P1.5.5.md) (done 2026-12-13)
- [~] P1.5.6 Reduce the cost of debug rule-limit tests without weakening the exact-limit and over-limit checks. The existing `literal_bytes_total` test in `crates/engine/tests/limits.rs` parses about 34 MiB of YAML and hit the shared test time cap during P3.3.2. Preserve the real parser coverage and check the effect on incremental builds. Needs: P3.1.7. → [task](tasks/P1.5.6.md)
- [x] P1.5.7 Use the existing test child guard in the older `a_status_wait_survives_a_stop_and_continue` CLI test, so a failed wait cannot leave a stopped test child behind. Preserve the stop/continue and exit assertions (found during P1.4.7 review). → [task](tasks/P1.5.7.md) (done 2026-12-15)
- [ ] P1.5.8 Measure integrated console observation overhead in disposable guests: same release agent with no reader and with authorized five-second refresh, small and capped windows, idle and build workloads, CPU, RSS, wall time, misses, gaps and alert latency. Keep direct sampler measurements separate. Needs: P10.1.5, P10.1.2.

### P1.6 First alert end to end

- [x] P1.6.1 First Linux alert end to end: in a disposable VM a benign scripted exec matches one packaged rule. Verify one stored alert with lineage, shown through `ctl alerts list`, `show` and `tail` and the event tap. Repeat acceptance with a frozen subscriber, no connected client and across agent restart; verify reconnect gaps. → [task](tasks/P1.6.1.md) (done 2026-12-16)
- [x] P1.6.2 Agent alert persistence: own the store in the daemon, keep SQLite off the event and control loops, drive `Alerter` (stamp, `bind` or `abandon`, `store_alert`, apply updates and `forget` on store errors). Persist `AgentAlert::QueueLoss` from `Queue::note_loss`, a critical health alert on refused pack and a health alert on skipped local rules. Expose dedupe and failure counters in status. P5.1.1 uses this service for list/get/ack. → [task](tasks/P1.6.2.md) (done 2026-12-15)
- [x] P1.6.3 Live alert delivery: serve `alerts.tail` with `subscribed` and cursor, replay via `list_alert_changes` and fan out every alert write with `SharedBody::alert`. Support `ctl alerts tail` with bounded slow-client handling. P5.1.1 covers list/get/ack and maps the store change position to the list cursor. → [task](tasks/P1.6.3.md) (done 2026-12-15)
- [x] P1.6.4 Live rule-match stage: use the real evaluator as a consumer next to the event tap, submit `Alerter::rule_match` with lineage and evidence to the alert service. Verify actual consumption of the packaged audit rule and benign scenario from P3.5.13. → [task](tasks/P1.6.4.md) (done 2026-12-16)
- [x] P1.6.5 Agent incident and allowlist lifecycle: `Entry::parse` stored entries, report invalid rows, refresh `Alerter::set_allowlist` after changes, schedule `expire_allowlist_entries` and count `Suppressed`. Call `close_open_incidents` at start, `Incidents::raised` after insert and `Incidents::repeated` after update; persist changes via `record_incident`, schedule `Incidents::expire`, report `IncidentCounters` and test recovery. → [task](tasks/P1.6.5.md) (done 2026-12-15)
- [ ] P1.6.6 Incident persistence after partial failure (from P1.6.5 review): test and bound recovery for a lost membership link or failed final close, including restart between alert and incident writes. Preserve the alert-first guarantee, original close reason and time where recoverable, and surface unrecoverable gaps. Needs: P1.6.5.
- [x] P1.6.7 Rule health reporting for home input and exhausted evaluations. Preserve all 128 pipeline counters and legacy IPC compatibility. Add bounded status and CLI coverage, and gated health signals distinct from queue loss; producers in P3.1.9 and P1.6.4. → [task](tasks/P1.6.7.md) (done 2026-12-16)

## P2 Linux sensor coverage

### P2.1 File sensor

- [ ] P2.1.1 fanotify notification group (`FAN_CLASS_NOTIF`, `FAN_REPORT_DFID_NAME` with FID) on watched trees: create, write-close, move, delete, attribute change; handle resolution with `open_by_handle_at`, counted errors on filesystems without usable handles. Uses the one `file.id` volume encoding all sensors share (fanotify fsid, eBPF `s_dev` and `st_dev` differ; from P1.2.2). RULES.md B.2: file-capability presence for `file.has_caps`. From P2.1.3: derive watch roots per FIM-WATCHLISTS.md section 8, choose and measure mark types, confirm the mount-mark and mark-limit facts the spec marks unverified. Needs: P1.4.2, P1.4.3.
- [ ] P2.1.2 Attribute file events to process keys. Needs: P2.1.1, P1.3.4.
- [x] P2.1.3 FIM watchlist format and default lists in `rules/fim/` (DETECTION.md expanded sensitive list including `/etc/environment`, `/etc/update-motd.d/`, apt/dnf hooks, polkit, NSS, `~/.ssh/config`, `~/.local/bin`, systemd generators, logrotate, sysctl; per-distro paths). → [task](tasks/P2.1.3.md) (done 2026-12-12)
- [ ] P2.1.4 Sensitive file reads filtered in kernel by eBPF on file open, matched by dentry and parent-directory inode (not the caller's path string) and refreshed when watched files are replaced by rename: `/etc/shadow`, SSH private keys, cloud/Kubernetes credentials, browser profiles, crypto wallets, password managers, GPG keys, `.git-credentials`, `.netrc`, shell history, and cross-process `/proc/<pid>/mem`. Decide whether `/proc/<pid>/mem` opens carry the open mode (write means injection; from P1.2.2). Needs: P1.1.2.
- [-] P2.1.5 Kernel-level clean-file skip cache in eBPF. (dropped: fanotify ignore marks already clear on modify; replaced by P2.1.6)
- [ ] P2.1.6 Clean-file cache via ignore marks on the fanotify permission group: per-file ignore mask without `FAN_MARK_IGNORED_SURV_MODIFY` (the kernel clears it on modify), `FAN_MARK_EVICTABLE` when the probe finds it, otherwise a bounded set with oldest-first removal; flush on rule update. From P3.3.1: ignore marks on FUSE and network filesystems can be poisoned (content changes without a local write); the digest cache skips non-local filesystems for the same reason. Needs: P2.1.7, P1.4.3.
- [ ] P2.1.7 fanotify permission group (`FAN_CLASS_CONTENT`, separate from P2.1.1) and dedicated responder thread: answers every event within a deadline (allow on timeout), never waits on analysis, allows the agent and its tracked helper processes; cache misses follow ADR-0013; systemd watchdog kills a hung agent so the kernel releases pending events. Acceptance: with the analysis path stalled, file opens under the mark still complete within the deadline. Needs: P1.4.2, P1.4.3.

### P2.2 Network sensor

- [ ] P2.2.1 Connection events per process: connect, accept, listen, close; TCP and UDP; IPv4 and IPv6. RULES.md B.2: failed connection attempts carry an outcome (port-scan rule). Needs: P1.1.2, P1.2.2.
- [-] P2.2.2 Per-remote-IP traffic accounting per process. (dropped: moved to v1 as P6.7.1)
- [-] P2.2.3 DNS queries and answers per process. (dropped: moved to v1 as P6.7.2)
- [ ] P2.2.4 Raw and packet sockets; promiscuous mode changes. Needs: P1.1.2.
- [ ] P2.2.5 Socket snapshot through netlink `sock_diag`: TCP and UDP in every network namespace, raw and packet sockets, joined to owners; replaces the `/proc/net` first version, which covers only the agent's network namespace (found in P1.3.3). From P1.2.5: `getxattr("system.sockprotoname")` on a descriptor link names a socket's protocol in any namespace and would close the snapshot's namespace and forged-row gaps (needs a rustix feature). Needs: P1.3.3.

### P2.3 Security syscalls and kernel events

- [ ] P2.3.1 ptrace and `process_vm_writev`. Needs: P1.3.1.
- [ ] P2.3.2 `memfd_create` and exec of memory or deleted files. Needs: P1.3.1.
- [ ] P2.3.3 Module load, `bpf()` loads by other processes, kexec, mount. Needs: P1.1.2.
- [ ] P2.3.4 Credential and capability changes. Needs: P1.3.1.
- [ ] P2.3.5 Process rename telemetry: `prctl(PR_SET_NAME)` and `/proc/<pid>/comm` writes (masquerading signal). Decide whether a `comm` write by another process records the writer (from P1.2.2). RULES.md B.2: a derived masquerading field comparing `comm` with the exe name. Needs: P1.3.1.

### P2.4 Auth and sessions

- [ ] P2.4.1 journald auth events: sshd (success and failure), sudo, su, login (systemd required, ADR-0011). Needs: P1.4.2.
- [ ] P2.4.2 Link login sessions (user, source IP) to the processes they start. Picks which session id links logins to processes: kernel sid in the snapshot or the login-session text on auth events (from P1.2.2). Needs: P2.4.1, P1.3.4.

### P2.5 Coverage and context

- [-] P2.5.1 Degraded-mode backends and coverage-gap report. (dropped: moved to v1 as P6.7.7)
- [ ] P2.5.2 Container awareness: cgroup to container id and runtime. Needs: P1.3.1.

## P3 Detection engine

### P3.1 Rule language

- [x] P3.1.1 Rule format v1 spec in DETECTION.md. Fixes the rule field mapping (`process.*` to the snapshot, `file.*` to payload fields; from P1.2.2). → [task](tasks/P3.1.1.md) (done 2026-12-12)
- [x] P3.1.2 Rule parser with line-numbered validation errors. → [task](tasks/P3.1.2.md) (done 2026-12-12)
- [x] P3.1.3 Evaluator: event-type-indexed dispatch, compiled multi-pattern matchers (Aho-Corasick / RegexSet), single-event and process-lineage conditions. RULES.md B.3: `~` covers only `/etc/passwd` accounts, not LDAP, sssd or systemd-homed users. RULES.md 5.6 defect (found in P2.1.3): home directories are not canonicalized, so homes behind symlinks give patterns that never match. Receives the validated model from P3.1.2; left to compile: `~` expansion with the home cap, matchers, the literal byte total after expansion, effective modes. Keep `net.remote.ioc` reserved until the active generation includes the IOC set (P3.3.7). From P1.2.5: the RULES.md 4.5 intro still says snapshot-seeded processes have no stdio; `enum_names` still hard-codes the open enums' names. From P3.2.1: fill `RuleMatch` for the alert builder (effective severity, cited events, lineage chain). Field resolution is P3.1.8; daemon publication is P3.1.9 and live consumption is P1.6.4. → [task](tasks/P3.1.3.md) (done 2026-12-16)
- [ ] P3.1.4 Evaluator: sequences and thresholds in time windows. RULES.md B.3: decide on a reorder buffer for sequences whose events arrive out of order. From P3.2.1: threshold group values go to the alert builder through `key_part`. Needs: P3.1.3.
- [ ] P3.1.5 Feed the directory prefixes of loaded rules' `file.path` patterns into the file sensor's watch set, so file rules on unwatched paths can fire (RULES.md B.2, found in P3.1.1). Needs: P3.1.3, P2.1.1, P2.1.3.
- [x] P3.1.6 Agent rule loader: read the rule directories under the source rules of RULES.md 2.3, report symlinks and unreadable files, hand files to the parser's rule-set assembly, raise a health signal on pack failure or skipped local files (found in P3.1.2: the parser does no file I/O). From P1.4.6: on reload, re-read the rule directories into a complete new rule set and swap it, failing as a whole; hook into the reloader. From P3.5.6 (PACKS.md 9): read the manifest once (capped), walk the pack root, call `verify_pack` then `decide`, parse every kind from the `VerifiedPack` without re-reading, and activate only if every kind loads. → [task](tasks/P3.1.6.md) (done 2026-12-13)
- [x] P3.1.7 Fix rule-set assembly for late-rejected local files: a local file rejected by the override check (R033) keeps its rule ids reserved and its counts in the totals, so a later valid local file with the same id is skipped with R014 and neither loads; RULES.md 11.3 says the other files still load (found by the P1.5.3 audit, reproduction in the test adequacy note). → [task](tasks/P3.1.7.md) (done 2026-12-13)
- [x] P3.1.8 Engine field resolution for single-event and lineage rules: typed values from common events and the process tree, preserving byte strings, truncation, absence and reserved-field errors (RULES.md 4–6). → [task](tasks/P3.1.8.md) (done 2026-12-15)
- [x] P3.1.9 Publish compiled rule generations atomically via ConfigState::rules(), with bounded, canonical passwd home inputs on reload, pack rejection and local-file isolation. Bound passwd input and drop/count/report excess entries before compilation; preserve last good homes on read failure and report the documented first-start fallback. Do not silently activate unimplemented conditions. Preserve per-file diagnostics and activation ownership for local overrides. Prove one shared matcher build on healthy input, bounded failure isolation, no leaked IDs or budgets, and atomic retention of the active generation on failure. → [task](tasks/P3.1.9.md) (done 2026-12-16)
- [x] P3.1.10 Bounded home directory input for rule compilation (split from P3.1.9). Parse passwd as bytes, canonicalize and deduplicate eligible homes, count over-limit, failed and unresolved inputs, preserve last good set with first-start fallback per RULES.md 5.6. No event-path I/O. → [task](tasks/P3.1.10.md) (done 2026-12-16)
- [ ] P3.1.11 Reconcile standalone regex validation and shared builder reservations (P3.5.13 v2 vs v3). Identify underlying size errors, correct parser guarantee, test singleton patterns and bounded reservation recovery without raising shared memory limits or hiding failed builds. Include scan accounting. Needs: P3.1.3, P3.1.9.
- [ ] P3.1.12 Preserve the engine pack diagnosis when local-only fallback compilation also fails. Test invalid pack plus exhausted local isolation, distinct from a verification or downgrade refusal. Keep the active generation intact and diagnostics bounded (from P3.1.9 review). Needs: P3.1.9.

### P3.2 Alerts

- [x] P3.2.1 Alert model: severity, confidence, category, ATT&CK ids, evidence, dedupe; stored locally. Adds what the P1.2.2 alert payload lacks: dedupe object key, first and last seen. Store side: a dedupe update call, and a way for clients catching up by sequence to see count updates (new migration; from P1.4.5). RULES.md B.2: a second process (for example the ptrace target) in alert evidence. From P1.4.2: raise the queue-loss health alert from `Queue::note_loss`. → [task](tasks/P3.2.1.md) (done 2026-12-13)
- [x] P3.2.2 Incident grouping per process tree or session. From P3.2.1: hook into the alerter's `Raise` and `Update`; escalating severity needs a store update that does not exist yet. → [task](tasks/P3.2.2.md) (done 2026-12-13)
- [x] P3.2.3 Allowlists (path, hash, lineage, user, rule) with expiry and audit trail. Settles the value encoding per scope and how the store's allowlist table relates to allowlist files in `rules.d` (from P1.4.5). From P3.2.1: decide whether the allowlist check runs before dedupe. → [task](tasks/P3.2.3.md) (done 2026-12-13)
- [x] P3.2.4 Docs follow-up to P3.2.3: `OVERVIEW.md` still says `rules.d` holds allowlists; `IOC-LISTS.md` and `DETECTION.md` point to task P3.2.3 where they should point to `ALLOWLISTS.md`. → [task](tasks/P3.2.4.md) (done 2026-12-13)

### P3.3 Content scanning

- [x] P3.3.1 SHA-256 IOC matching with a userspace verdict cache keyed by file identity. RULES.md B.2: IP IOC lists for `net.remote.ioc`, needed by P3.5.5. → [task](tasks/P3.3.1.md) (done 2026-12-12)
- [~] P3.3.2 YARA-X scanning engine (yara-x 1.19.0 or later) (the on-demand `ctl scan` request is split off as P3.3.8), targeting executables, scripts and libraries, skipping large media, with size and time limits and measured memory. From P3.3.1: reuse `open_regular` and `FileHasher`; YARA-X verdicts need their own rule-set generation if cached. From P3.5.6: set `ContentKind::Yara.supported_format()` and the YARA content format version. Needs: P1.4.4, P1.4.5. → [task](tasks/P3.3.2.md)
- [ ] P3.3.3 Scan on write-close and on exec (SHA-256 IOC and YARA-X); clean verdicts set ignore marks on the permission group. From P3.2.1: call `build_known_bad_alert` (rule id `ioc:<list id>`). Needs: P3.3.1, P3.3.2, P3.3.9, P2.1.1, P2.1.6, P2.1.7.
- [ ] P3.3.4 Scan profiles: quick (persistence locations, running binaries, `/tmp`, `/dev/shm`, Downloads), full, and custom. Needs: P3.3.2.
- [ ] P3.3.5 Install and boot scan of every running binary and loaded shared library. Needs: P1.3.3, P3.3.2.
- [ ] P3.3.6 Low-priority background scan scheduler: idle CPU and I/O priority (`nice`/`ionice`), throttling or pausing on battery or high host load. Needs: P3.3.2.
- [~] P3.3.7 Agent IOC list loader: read the packaged and local `*.ioc.txt` files, report symlinks and unreadable files, feed the set builder, swap the set atomically and raise a health signal on failure; mirrors P3.1.6 for rules (found in P3.3.1). From P3.5.6: take the IOC files from `VerifiedPack::files_of`; all content kinds swap together. From P3.1.6: plug into `verify_and_build` in the agent's `rules` module and extend `local_want` with the IOC suffix. Needs: P3.3.1, P3.1.6. → [task](tasks/P3.3.7.md)
- [ ] P3.3.8 On-demand scan through the control socket: `ctl scan <path>` runs the YARA-X and SHA-256 IOC scan in the agent with the scanner's limits and reports findings (split from P3.3.2 on 2026-12-13 so the engine work does not overlap agent work in progress). Needs: P3.3.2, P3.3.9, P3.1.6, P1.4.4.
- [ ] P3.3.9 Agent YARA loader: replace the P3.3.2 refusal guard with compilation from verified pack bytes. Publish the compiled set and generation with rules and IOCs, refuse the whole pack on failure and retain active content on failed reload. Test real pack startup and reload. Needs: P3.3.2, P3.3.7.
- [ ] P3.3.10 Read local IOC lists one file at a time through the bounded directory walker. Preserve deterministic ordering, file checks, aggregate limits and whole-pack reload semantics. Test buffer lifetimes with small fixtures; distinguish raw input bytes from total RSS (found in P3.3.7). Needs: P3.3.7.

### P3.4 Integrity

- [ ] P3.4.1 FIM baseline database and real-time diff, including a timestomp signal (mtime moved backwards). Fixes the `xattrs` JSON shape of the FIM baseline table (from P1.4.5). RULES.md B.2: FIM content-change signals (user added, PATH changed). From P2.1.3: write the watchlist parser on the rule parser's YAML reader (codes F001 and up), the ownership table, writer check and built-in `agent` list; turn the `rules/fim/README.md` checks into tests; the baseline needs a symlink's target text, which SCHEMA.md lacks; settle the open points of FIM-WATCHLISTS.md section 15. From P3.2.1: `fim:` alerts need an input type in the alert builder. From P3.5.6: take the packaged watchlists from `VerifiedPack::files_of(ContentKind::Fim)`. From P3.1.6: plug the watchlist loading into `verify_and_build` in the agent's `rules` module. Needs: P2.1.2, P2.1.3, P1.4.5.
- [ ] P3.4.2 Metadata-first scheduled verification (compare size, mode, owner, mtime, ctime; hash only on change); classes sensitive, system, custom. Needs: P3.4.1.
- [ ] P3.4.3 Package integrity verification (dpkg, rpm), trusting unmodified package DB checksums to avoid redundant hashing; package-transaction detection from the package manager's process tree, lock and log files. RULES.md B.2: expose `process.pkg_transaction` per process, not only to FIM. From P2.1.3: expose the package manager's executable path so the provenance check applies to transaction downgrades. Needs: P3.4.1.

### P3.5 Rule pack v1 (catalog in DETECTION.md; each rule with a scenario and a test)

- [ ] P3.5.1 Execution rules: reverse shells and socket one-liners, download-and-exec, exec from temp dirs, fileless memfd or deleted-file exec, web servers spawning shells, encoded or obfuscated command lines (each with scenario and test). RULES.md B.3: `curl | sh` needs unordered steps or pipe-peer telemetry. From P1.2.5: choose `net_socket` or the cautious `[net_socket, socket]` for the reverse-shell rule. From P3.5.6 (applies to every content task): a change to a file under `rules/` updates `rules/pack.manifest` and raises `#version` in the same commit. Needs: P3.1.4, P3.6.3, P2.1.2, P2.2.1, P2.3.2.
- [ ] P3.5.2 Persistence rules, part 1: cron, anacron, at, logrotate; systemd units, timers and generators; shell startup, `/etc/environment`, motd; SSH authorized keys and config (each with scenario and test). Needs: P3.1.4, P2.1.2, P2.1.3.
- [ ] P3.5.3 Privilege escalation rules: new SUID/SGID or file capability, unexpected uid 0, unusual writes to `/etc/passwd` or `/etc/shadow` (each with scenario and test). File-capability presence is not in `FileMeta` yet (from P1.2.2). Needs: P3.1.4, P2.1.2, P2.3.4, P3.4.1.
- [ ] P3.5.4 Credential access and data-stealer rules: reads of `/etc/shadow`, SSH keys, cloud and Kubernetes credentials, browser, wallet, password-manager, GPG and history files, `/proc/<pid>/mem` (each with scenario and test). Needs: P3.1.4, P2.1.4.
- [ ] P3.5.5 Command and control, exfiltration and impact rules: IOC IPs, raw and packet sockets, promiscuous interfaces, mass deletion in configured data directories (each with scenario and test); DNS, volume and miner rules follow in P6.6.7. RULES.md B.3: mass deletion in operator-configured directories: local rule template or a FIM-class field. Needs: P3.1.4, P2.1.2, P2.2.1, P2.2.4, P3.3.1.
- [x] P3.5.6 Rule pack versioning and per-rule enable and disable. From P3.1.2: decide whether skipped non-rule files in a pack get a warning, and whether an override in a pack keeps code R006. From P1.2.5: RULES.md 11.4 should say new enum values are treated like new event kinds (no format bump; packs declare a minimum agent version). → [task](tasks/P3.5.6.md) (done 2026-12-13)
- [-] P3.5.7 Automatic signed rule and signature updates. (dropped: moved to v1 as P6.7.3, with downgrade protection)
- [ ] P3.5.8 PATH and library hijacking rules: shadowing system commands, PATH edits in shell startup/`/etc/environment`/sudo `secure_path`, writable dirs in root PATH, `LD_PRELOAD`/`LD_LIBRARY_PATH` to writable dirs (each with scenario and test). Needs: P3.1.4, P2.1.2, P2.1.3.
- [ ] P3.5.9 Initial YARA and IOC content: evaluate sources, check licenses against the ADR-0009 content policy (record source URL and license in `rules/yara/README.md` and `rules/ioc/README.md`), import script, refresh policy. From P3.3.1: pack files are `<id>.ioc.txt` in the IOC-LISTS.md format; an optional GPL pack needs its own design first. Needs: P3.3.1, P3.3.2.
- [ ] P3.5.10 Persistence rules, part 2: `ld.so.preload` and `LD_PRELOAD` in services, kernel module load, PAM and polkit, apt/dnf hooks, rc scripts, XDG autostart, udev rules, new users or groups, sudoers (each with scenario and test). Needs: P3.1.4, P2.1.2, P2.1.3, P2.3.3.
- [ ] P3.5.11 Defense evasion rules: log and history tampering, timestomping, masquerading, direct `ld.so` exec, ptrace and `process_vm_writev`, stopping security tooling, eBPF loads by unexpected processes (each with scenario and test). Needs: P3.1.4, P2.1.2, P2.3.1, P2.3.3, P2.3.5, P3.4.1.
- [ ] P3.5.12 Discovery and lateral movement rules: recon bursts from non-interactive parents, port scanning, outbound SSH from non-SSH clients, SSH brute force against this host (each with scenario and test). Needs: P3.1.4, P2.2.1, P2.4.1.
- [x] P3.5.13 First packaged Linux execution audit rule (split from P1.6.4): match narrowly scoped Bash invocations with a direct script-path argument under /dev/shm. Require verified actor identity, real-pack tests and close negatives, updated manifest and harmless offline guest scenario. → [task](tasks/P3.5.13.md) (done 2026-12-16)

### P3.6 Provenance and lightweight anomaly

- [ ] P3.6.1 First-seen tracking: new binary run on host, new parent-child pair, new network destination for a process, SSH login from a new IP or user, first sudo by a user. Fixes how each first-seen kind encodes subject and object in the store (from P1.4.5). Needs: P1.4.5, P1.3.4, P2.2.1, P2.4.1.
- [ ] P3.6.2 Binary provenance: packaged and unmodified (dpkg/rpm) versus unknown, recently written or in a user-writable directory. RULES.md B.2: a user-writable-directory signal for the PATH and LD_PRELOAD rules. Needs: P3.4.3.
- [ ] P3.6.3 Suspicious command-line analyzer: base64/hex blobs, encoded payloads and high-entropy arguments. Needs: P3.1.3.

## P4 Response

### P4.1 Control

- [ ] P4.1.1 Modes off, audit, protect; global and per rule; default audit (ADR-0006). From P1.4.6: read the mode from `ConfigState::current()` at each decision; reload already publishes it. Needs: P3.2.1.
- [ ] P4.1.2 Guards: critical-process list, self, active operator SSH sessions, allowlist, package-owned file protection, rate limits, dry run. Defines the policy-private approval type executors accept (P1.2.4 boundary). From P3.2.3: reuse `Allowlist::check` on the alert acted on. Needs: P4.1.1, P3.2.3, P2.4.2, P3.4.3.
- [ ] P4.1.3 Action audit records. Decides the audit `action` column form: bare action names from `ActionKind` or a dotted name as SCHEMA.md says (from P1.2.4). Needs: P4.1.1.

### P4.2 Process and file actions

- [ ] P4.2.1 Kill and suspend (SIGSTOP or cgroup freeze) for a process or tree. Needs: P4.1.2.
- [ ] P4.2.2 Quarantine vault: copy by descriptor across filesystems (`EXDEV`), unlink only if the path still names the same file, hardlink count recorded, exact restore with an optional allowlist entry. Decides who assigns the vault entry id, store or vault (from P1.4.5). Needs: P4.1.2.
- [ ] P4.2.3 Pre-execution block via fanotify `FAN_OPEN_EXEC_PERM` through the P2.1.7 responder (fail open; cache misses per ADR-0013); document the gaps (interpreter scripts, `ld.so <file>`, memfd exec). Acceptance: in protect mode a known-bad test file fails to exec; with the analysis path stalled, exec still completes. From P3.3.1: hashing 64 MiB took 37 ms with SHA extensions and 151 ms with the software backend, over the 100 ms budget of ADR-0013; derive the size cap from measured throughput or lower the default; never hash on the responder thread. Needs: P4.1.2, P3.3.3.

### P4.3 Network actions

- [ ] P4.3.1 IP block via nftables set with expiry in the agent's own table (`input`, `output` and `forward` hooks); re-applied and alerted on unexpected flush; tested alongside firewalld, ufw and Docker. Acceptance: a blocked test IP is unreachable from the host and from a container; a `flush ruleset` is detected and the block restored. Needs: P4.1.2.
- [-] P4.3.2 Host isolation. (dropped: moved to v1 as P6.7.4)

## P5 Local operations (MVP release)

### P5.1 CLI

- [x] P5.1.1 `ctl alerts` list, show, acknowledge. Adds the ack state on alert items, an unacknowledged-only filter and the `alerts.ack` request (change role), all additive (from P1.2.3). From P3.2.1: show count, first and last seen, the reopened state and audit history. From P1.2.6: new commands map `unavailable` to exit 1 and `busy` to exit 10. For integration after P1.6.2 and P5.1.7: acknowledge and read back the updated alert in one serialized store request (no intervening reopen), using peer identity and agent time; return the original acknowledgement on retry. Test concurrent repeat ordering. Fill IPC pages in increasing ChangeSeq order with byte-bounded reads; a later change to the same key can appear again, so preserve it and advance the cursor. Never wait on a client while holding the store. Take the latest 16 audit records in sequence order with truncation on get, and document that a filtered list is not a live mirror. → [task](tasks/P5.1.1.md) (done 2026-12-15)
- [ ] P5.1.2 `ctl` scan (profiles) and quarantine commands. Needs: P5.1.1, P3.3.4, P4.2.2.
- [x] P5.1.3 `ctl` process tree view. → [task](tasks/P5.1.3.md) (done 2026-12-16)
- [ ] P5.1.4 `ctl report`: scan history and daily or weekly summary reports. Needs: P1.4.5, P3.3.4.
- [ ] P5.1.5 `ctl` rules, allowlist, mode, resume and unblock commands. From P3.5.6: implement RULES.md 9.5 (managed `ctl-<ID>.rules.yaml`, the refusals, validate then rename then reload). From P3.2.3: validate with `Entry::parse` before `add_allowlist_entry`. From P1.6.5: refresh the live allowlist on successful changes and surface per-entry suppression accounting. Needs: P5.1.1, P3.2.3, P3.5.6, P4.1.1, P4.2.1, P4.3.1.
- [~] P5.1.6 `ctl` incident list and show, and an incident cursor in the alert list and tail requests (found in P3.2.2; the store has `get_incident` and `list_incident_changes`, no lookup of the incident of an alert yet). Needs: P5.1.1, P3.2.2. → [task](tasks/P5.1.6.md)
- [x] P5.1.7 Alert store queries for P5.1.1: filter change pages by acknowledgement state, expose reopened state and bounded per-alert acknowledgement and reopen history. Preserve change cursor order and existing store callers. → [task](tasks/P5.1.7.md) (done 2026-12-15)
- [x] P5.1.8 Conditional acknowledgement for desktop confirmation: check the expected agent boot, alert revision and unacknowledged state atomically, preserving legacy CLI behaviour and refusing unsupported agents. → [task](tasks/P5.1.8.md) (done 2026-12-17)
- [~] P5.1.9 `ctl` allowlist add/remove, rule override (`ctl rules set/reset`) and global mode (`ctl mode`) commands (split from P5.1.5 so operational CLI mutations ship without waiting on P4 enforcement). Validate allowlist entries with `Entry::parse`, refresh the live allowlist on change, and manage `rules.d/ctl-<ID>.rules.yaml` atomically with validation and reload (RULES.md 9.5). Needs: P5.1.1, P3.2.3, P3.5.6, P1.6.5, P1.4.6. → [task](tasks/P5.1.9.md)

### P5.2 Outputs

- [ ] P5.2.1 Alert output to journald and a JSON lines file. The file line form is `{"v":1,"type":"event","body":…}` (P1.2.3); a flatter form for SIEM tools would be a product choice. Needs: P3.2.1.
- [ ] P5.2.2 Webhooks (Discord, Slack, ntfy, generic JSON) with likely secrets in command lines redacted by default; email moves to v1 (P6.7.5). Decides whether a group- or world-readable `agent.toml` is refused once it holds secrets (from P1.4.1). From P1.4.6: output keys with secrets go into `SECRET_KEYS` and the `RELOAD` table. Needs: P5.2.1.
- [-] P5.2.3 Desktop notifications on GUI hosts. (dropped: moved to v1 as P6.7.6)

### P5.3 Install and run

- [x] P5.3.1 systemd unit: resource limits (`MemoryHigh` throttle under a higher `MemoryMax`), watchdog, restart policy. From P1.4.2: `READY=1` and watchdog notifications, `RestartPreventExitStatus` for exit codes 2 and 3; a release profile must keep unwinding, since sensor panics are caught at the thread boundary. → [task](tasks/P5.3.1.md) (done 2026-12-13)
- [ ] P5.3.2 Native packages: deb and rpm with default config and the packaged rule packs. From P5.3.1: binaries install to `/usr/bin`, the unit to `/usr/lib/systemd/system/`; the package creates the admin group; record in an ADR-0011 note that the oldest systemd in the matrix is 249 (Ubuntu 22.04), not 252. From P3.5.6: ship `rules/pack.manifest` with the pack, root-owned. Require the P1.3.1 process sensor build gate for shipped Linux agents and verify the embedded object; never distribute the sensorless development build. Remap local paths including Cargo registry panic locations and verify the packaged agent and ctl contain no build-machine paths (P1.3.1 VM artifacts are not distributable). Needs: P5.3.1, P0.1.3.
- [ ] P5.3.3 Local store retention and size caps. Open time grows with database size because of the integrity check on open (from P1.4.5). From P5.1.7: check startup time for the acknowledgement/change index on a populated store and filtered paging plans after any statistics update; account for per-alert audit history growth. Needs: P1.4.5.
- [ ] P5.3.4 First-run onboarding: running-binary and quick scan, initial FIM baseline, audit learning period. Needs: P3.3.4, P3.3.5, P3.4.1, P3.6.1.
- [x] P5.3.5 Tarball release layout, install script and static-build feasibility. From P5.3.1: the release binary needs glibc 2.34, which every matrix entry has; older distributions need a static build. From P1.4.6: a binary built on a newer glibc carries weak references to glibc 2.39 symbols through `std::process`, and the loader warns on every run on Rocky 9, Ubuntu 22.04 and Debian 12; release builds need an old-glibc build host or a static build. Require the P1.3.1 process sensor build gate for shipped Linux agents and verify the embedded object; never distribute the sensorless development build. Remap local paths including Cargo registry panic locations and verify the packaged agent and ctl contain no build-machine paths (P1.3.1 VM artifacts are not distributable). → [task](tasks/P5.3.5.md) (done 2026-12-17)
- [ ] P5.3.6 Always-on service (ADR-0016): packages and install script enable and start the unit (`WantedBy=multi-user.target`), it starts at boot before any login, `Restart=always` with a start-rate limit, no socket or on-demand activation; stopping or disabling needs root and raises an alert. Acceptance: in a VM, after reboot with nobody logged in the agent runs and alerts; after `kill -9` systemd restarts it. From P5.3.1: the VM test covers start, restart, watchdog and stop on all six entries but not a real reboot with nobody logged in. From P5.3.5: verify installed state and retry receipts after failed activation and after a failed stop, including unit enablement, links, access and retained state. Needs: P5.3.1, P5.3.2, P5.3.5.
- [ ] P5.3.7 Admin-group membership through NSS (LDAP, SSSD, systemd-userdb): the control socket reads only `/etc/passwd` and `/etc/group` today (found in P1.4.4). Needs: P1.4.4.
- [~] P5.3.8 Build the desktop and login helper for the older supported GNU libc baseline without weak GLIBC_2.39 loader warnings. Verify startup and required desktop library availability separately from CLI support. Needs: P5.3.5, P10.1.4, P6.7.6. → [task](tasks/P5.3.8.md)

### P5.4 Release

- [ ] P5.4.1 User documentation: install, configure, tune, enable protect mode. Needs: P5.1.2, P5.3.4.
- [ ] P5.4.2 MVP release checklist and tag. Needs: P0.1.3, P0.1.4, P0.1.5, P0.2.3, every other P1 to P5 task.

## P6 Hardening, performance and v1 detections (v1 release)

### P6.1 Self-protection

- [ ] P6.1.1 Guard agent binary, config, rules and state: BPF LSM hooks on write, unlink, rename and attribute change where the kernel enables them; FIM tamper alerts and MAC policy guidance elsewhere (fanotify cannot block these). Needs: P1.4.3, P3.4.1.
- [ ] P6.1.2 Detect stop and tamper attempts; disable passphrase; last-gasp alert to remote outputs. Needs: P5.2.2.
- [ ] P6.1.3 Service hardening review of the systemd unit once sensors and actions exist: `CapabilityBoundingSet` from the real capability list, `RestrictAddressFamilies`, `SystemCallFilter`, `UMask`; the unit deliberately sets only `NoNewPrivileges`, `LockPersonality` and `SystemCallArchitectures` today (found in P5.3.1). Needs: P2.1.7, P4.2.1, P6.3.2.

### P6.2 Supply chain

- [ ] P6.2.1 Signed releases. Needs: P5.3.2.
- [ ] P6.2.2 Rule-pack signing key rotation per ADR-0012 (at most two trusted keys during a rotation; downgrade protection ships in P6.7.3). From P3.5.6: where a key-rotation announcement lives in a pack is a manifest-format question (PACKS.md 12). Needs: P6.7.3.

### P6.3 Robustness

- [ ] P6.3.1 Fuzz targets: rule parser, control-socket messages, file and archive inputs to scanners. Needs: P3.1.2, P1.4.4, P3.3.2, P6.5.1.
- [ ] P6.3.2 Sandboxed scanner process (seccomp that allows YARA-X's Wasmtime JIT, no network, limits), exempted from the permission responder as a tracked helper. Acceptance: scanning a crafted file cannot open the network or files outside its input. From P1.4.6: spawning the scanner child with `std::process` hits the glibc 2.39 loader warning on older distributions; decide the spawn mechanism with P5.3.5. Needs: P3.3.3.

### P6.4 Performance, compatibility and release

- [ ] P6.4.1 Performance pass against PLAN.md budgets; publish numbers. Needs: P5.4.2.
- [ ] P6.4.2 Distro and kernel test matrix in VMs with the packaged agent. Needs: P0.2.7, P5.3.2.
- [ ] P6.4.3 External security review before v1. Needs: P6.1.2, P6.3.2.
- [ ] P6.4.4 v1 release checklist and tag. Needs: P5.4.2, every other P6 task.

### P6.5 v1 scanning and device coverage

- [ ] P6.5.1 Archive scanning (zip, tar, gz, xz) with depth, compression-ratio and size limits (zip-bomb safe). Needs: P3.3.2.
- [ ] P6.5.2 Optional ClamAV integration (`clamd` unix socket) with strict timeouts. Needs: P3.3.2.
- [ ] P6.5.3 USB attach alerts and optional quick scan on mount. Re-adds the `usb.attach` kind with its payload (removed in P1.2.2). Needs: P2.1.1, P3.3.2.
- [ ] P6.5.4 Lower-severity PUA and hacktool category (unwanted software, miners, scanners). Needs: P3.2.1, P3.5.6.

### P6.6 v1 behavioral and host detections

- [ ] P6.6.1 Risk score per process tree; escalate suspicious trees to deeper checks (deep scan, later memory scan and pcap). Needs: P3.2.2, P3.3.2, P3.6.1, P3.6.2.
- [ ] P6.6.2 Unusual login heuristics: new IP or country, odd hours, success right after brute-force failures. Needs: P3.6.1, P6.6.3.
- [ ] P6.6.3 Network intelligence: offline GeoIP and ASN lookup, DGA domain detection, new listening ports, first-time network process, Tor indicators. Needs: P6.7.2, P3.6.1.
- [ ] P6.6.4 Desktop spyware signals: opens of input devices (`evdev`), cameras (`video4linux`) and sound devices by unusual processes; PipeWire and portal capture clients where those services expose them (Wayland). Needs: P2.1.4.
- [ ] P6.6.5 Supply-chain install-script detection: npm, pip, cargo and similar spawning shells or unexpected network connections. Needs: P3.1.4, P2.2.1.
- [ ] P6.6.6 Boot integrity checks: Secure Boot state, kernel boot options (`/proc/cmdline`), `/boot` and bootloader changes. Needs: P3.4.1.
- [ ] P6.6.7 v1 network and miner rules: IOC domains, large uploads to rare destinations, cryptominer pool domains and sustained CPU by unknown binaries from periodic per-process CPU sampling (each with scenario and test). Needs: P3.1.4, P6.7.1, P6.7.2.

### P6.7 v1 telemetry and outputs (moved from MVP)

- [ ] P6.7.1 Per-remote-IP traffic accounting per process (bytes and packets in and out). Needs: P2.2.1.
- [ ] P6.7.2 DNS queries and answers per process; IP-to-domain cache. Attribute lookups to the requesting app, not the local resolver service (`systemd-resolved`); evaluate resolver uprobes; DNS over HTTPS is out of reach. Needs: P2.2.1.
- [ ] P6.7.3 Automatic signed rule and signature updates: scheduled fetch, signature verification before parsing or deserializing, monotonic pack version (downgrade protection), atomic swap, ignore-mark flush, rollback on failure, `ctl update`. Source and signing per ADR-0012 (release assets, Ed25519 minisign signatures). From P3.5.6: verify the signature over the exact manifest bytes before `verify_pack`; store the active and previous `PackRecord` and use `Request::Rollback`; check `channel`; an archive transport needs its digest signed before unpacking (PACKS.md 12). Needs: P3.5.6, P3.5.9, P2.1.6, P5.1.5.
- [ ] P6.7.4 Host isolation that keeps loopback, the allowlist and the operator's SSH access; auto-expiry; agent's own nftables table, re-applied after a flush; `ctl isolate` and `ctl unisolate`. Needs: P4.3.1, P2.4.2, P5.1.5.
- [ ] P6.7.5 Email alert output, with the same secret redaction as webhooks. Needs: P5.2.1.
- [x] P6.7.6 Desktop notifications on GUI hosts through a per-user session helper (the root daemon has no session bus). Use committed alert subscriptions independently of journald output, per the accelerated desktop request. → [task](tasks/P6.7.6.md) (done 2026-12-16)
- [~] P6.7.8 Session helper lifecycle (ADR-0016): starts on every graphical login as a systemd user unit (XDG autostart fallback), independent of the desktop app; reconnects after agent restarts; on login shows unacknowledged alerts raised while the user was away. Needs: P6.7.6, P1.4.7. → [task](tasks/P6.7.8.md)
- [ ] P6.7.7 Degraded-mode backends for kernels below the support floor (netlink proc connector, sock_diag polling, inotify) and coverage-gap report in `ctl status` (moved from P2.5.1). Needs: P1.4.3, P1.4.4.

## P7 Advanced detection

### P7.1 Network depth

- [ ] P7.1.1 Packet metadata: TLS SNI, JA4, HTTP host. Needs: P2.2.1.
- [ ] P7.1.2 Opt-in local pcap ring for flagged flows: size-capped, never sent to remote outputs. Needs: P7.1.1.
- [ ] P7.1.3 Beaconing and DNS-tunneling detection. Needs: P6.7.1, P6.7.2.

### P7.2 Behavior depth

- [ ] P7.2.1 Per-host baselines and anomaly scoring (learning mode). Needs: P5.4.2, P3.6.1.
- [ ] P7.2.2 Ransomware: canary files, write entropy, rename rate. Needs: P2.1.2.

### P7.3 Host depth

- [ ] P7.3.1 Rootkit cross-view checks; foreign eBPF programs; kernel taint. Needs: P2.3.3.
- [ ] P7.3.2 Process memory scanning with YARA-X (opt-in). Needs: P3.3.2.
- [ ] P7.3.3 Hardening and posture report. Needs: P5.4.2.
- [ ] P7.3.4 Container escape detections (namespace breakouts, sensitive host mounts, cgroup `release_agent` abuse). Needs: P2.5.2, P2.3.3.
- [ ] P7.3.5 BPF LSM enforcement backend where the kernel enables it (`bprm_check_security`, `mmap_file`, `file_open`); closes the `FAN_OPEN_EXEC_PERM` gaps. Needs: P1.4.3, P4.2.3.

### P7.4 Opt-in extras

- [-] P7.4.1 TLS plaintext via uprobes. (dropped: no TLS plaintext inspection, decided 2026-12-12, Q7)
- [ ] P7.4.2 Rollback of protected directories via filesystem snapshots. Needs: P4.2.2.
- [ ] P7.4.3 Threat-intel feed ingestion with license checks. Needs: P3.3.1.

## P8 Windows

### P8.1 Windows sensor

- [ ] P8.1.1 Research note and ADR: ETW user-mode sensor first; driver and WHQL signing path later. Needs: P6.4.4.
- [ ] P8.1.2 Windows sensor MVP via ETW. Needs: P8.1.1.

## P9 macOS

### P9.1 macOS sensor

- [ ] P9.1.1 Research note and ADR: Endpoint Security system extension (Swift) with a bridge to the Rust core. Needs: P8.1.1.
- [ ] P9.1.2 Apply for the Endpoint Security entitlement (owner action; long lead time). Needs: P9.1.1.
- [ ] P9.1.3 macOS sensor MVP: exec, file and network events into the shared engine. Needs: P9.1.2.

## P10 Desktop app (Linux, advanced by owner request 2026-12-16)

Design: `docs/design/DESKTOP-APP.md` (ADR-0015, ADR-0021). The Linux app
is an unprivileged client of the agent's control socket, like `ctl`.

### P10.1 Foundations

- [x] P10.1.1 Research note and ADR: GUI toolkit (gtk4-rs with libadwaita, Tauri, iced, Slint) against the design, Wayland and X11 support, accessibility, packaging and binary size. Owner requested Linux GUI and installer before v1; record the updated sequencing and use the working name pending Q18. → [task](tasks/P10.1.1.md) (done 2026-12-16)
- [x] P10.1.2 Control-socket read API for the app: alert detail with process lineage, timeline and score breakdown; process snapshot grouped by service; sensor rates and overhead; streamed updates; same peer-credential roles as `ctl`. Reuse existing status and alerts and the live process API; separate actions from read access. → [task](tasks/P10.1.2.md) (done 2026-12-17)
- [x] P10.1.3 Isolated desktop visual test environment and reproducible capture recipe for the installed GTK/WebKit client on Ubuntu. → [task](tasks/P10.1.3.md) (done 2026-12-16)
- [x] P10.1.4 Native unprivileged desktop runtime with isolated WebKit window, typed local-only bridge, and desktop entry. → [task](tasks/P10.1.4.md) (done 2026-12-16)
- [x] P10.1.5 Bounded local socket, executable-file and resource observations for the desktop and CLI. → [task](tasks/P10.1.5.md) (done 2026-12-16)
- [x] P10.1.6 Bounded store-backed action history for the desktop and CLI. → [task](tasks/P10.1.6.md) (done 2026-12-16)
- [~] P10.1.7 Per-action polkit authorization for desktop alert acknowledgement (ADR-0021), with a bounded helper, explicit cancellation and refusal, no generic command runner and no automatic retries. Needs: P10.1.4, P5.1.1. → [task](tasks/P10.1.7.md)
- [ ] P10.1.8 Handle a stalled or failed observation worker without making every later reader wait the full deadline. Keep sampling single-flight, never publish late results, and show stale or unavailable data honestly. Needs: P10.1.2.

### P10.2 Screens

- [x] P10.2.1 App shell: sidebar, top bar, command search, host status, mode control, Monochrome theme tokens and Watcher logo assets from `docs/design/`. Build the independently testable shell before connecting data providers. → [task](tasks/P10.2.1.md) (done 2026-12-16)
- [x] P10.2.2 Overview screen: status strip, process map, needs-review list, activity chart, sensors. → [task](tasks/P10.2.2.md) (done 2026-12-17)
- [x] P10.2.3 Alert detail screen: alert list, attack chain graph, timeline, score breakdown, response actions that go through the ADR-0006 guards. → [task](tasks/P10.2.3.md) (done 2026-12-17)
- [x] P10.2.4 Processes screen: live hex process map grouped by service, filters, process inspector. → [task](tasks/P10.2.4.md) (done 2026-12-17)
- [x] P10.2.5 Network and Files: bounded live host observations with source, coverage and error states. → [task](tasks/P10.2.5.md) (done 2026-12-17)
- [x] P10.2.6 Quarantine, Allowlist and Response log: real local records and authenticated operator actions. → [task](tasks/P10.2.6.md) (done 2026-12-17)
- [x] P10.2.7 Rules and Settings: effective generation, safe preferences and authenticated changes. → [task](tasks/P10.2.7.md) (done 2026-12-17)
- [ ] P10.2.8 Visual acceptance: capture every screen, tab, menu, dialog, state and string at normal and constrained layouts, fix defects and recheck. Needs: P10.2.2, P10.2.3, P10.2.4, P10.2.5, P10.2.6, P10.2.7.

### P10.3 Desktop integration and release

- [x] P10.3.1 Top bar status icon with watching, alert and paused states, built on the per-user session helper from P6.7.6. → [task](tasks/P10.3.1.md) (done 2026-12-17)
- [ ] P10.3.3 Desktop app lifecycle (ADR-0016): closing the window ends only the UI process; the agent and session helper keep running; on start the app connects, shows state and alerts since it last ran, and shows a clear state when the agent is stopped. Acceptance: with the app closed, a scenario alert still raises a desktop notification and appears in the app on next start. Needs: P10.2.1, P6.7.8.
- [ ] P10.3.4 One desktop install (ADR-0017): the single desktop download installs the app, the agent service, `ctl` and the session helper; enables and starts the service during install; the installing user can open the app and see status with no extra setup; changes from the app ask for administrator authentication (polkit). Acceptance: on a clean desktop VM, installing only the downloaded file leaves the agent running, the app in the menu and notifications working after the next login; closing the app leaves the agent running. Needs: P10.3.2, P5.3.6, P6.7.8.
- [ ] P10.3.5 Desktop uninstall choice (Q16): uninstalling the app asks whether to remove the agent service as well or keep protection running; a non-interactive removal (no way to ask) keeps the service and prints how to remove it. Acceptance: in a VM, both answers leave the host in the chosen state with no orphaned units, sockets or session helper autostart entries. Needs: P10.3.4.
- [ ] P10.3.2 Desktop app packaging: deb and rpm, desktop entry, icon set, AppStream metadata. Needs: P10.2.2, P10.2.3, P10.2.4, P10.3.1, P5.3.2.
- [~] P10.3.6 Installed Linux GUI acceptance (split from P10.1.3/P10.1.4): verify menu entry and actual agent-backed non-root client at first launch and after relogin, X11 and Wayland, Ctrl+K focus return, outstanding reads cancelled on close, service independence, notification and permission behavior. Capture installed views separately from isolated debug and fixture renders. Needs: P10.1.3, P10.1.4, P5.3.5, P6.7.6. → [task](tasks/P10.3.6.md)
