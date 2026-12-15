# tests/integration

Integration tests that load sensors and exercise enforcement. They need root and must run in a disposable VM, never on a workstation with real enforcement on.

How to create, use and destroy the VM, the distribution matrix and the safety rules: [../README.md#test-vm-guide](../README.md#test-vm-guide).

Run them with the VM runner: `sh scripts/vm-test.sh <entry> <artifacts> -- <command>` ([../../scripts/README.md](../../scripts/README.md#vm-test-runner)).

Status: `systemd-unit.sh` (P5.3.1; reload checks P1.4.6); `exec-spike.sh` (P1.1.1; run on rocky9 and fedora, P1.1.2); `exec-sensor.sh` (P1.3.1; written, not run yet). VM guide done (P0.2.4); automated VM runner done (P0.2.7). See docs/progress/TRACKER.md.

## systemd-unit.sh

Installs the release `antimalware-agent` and `antimalware-ctl`, the unit
and the default `agent.toml` by hand (no package yet), then checks as
root:

- `systemd-analyze verify` accepts the unit;
- (a) `systemctl start` returns after `READY=1` and the unit is active;
- (b) the ready line is in the journal at priority info;
- (c) state directory, host id, runtime directory and control socket
  with their owners and modes;
- (d) `antimalware-ctl status` as root prints the host id;
- (e) memory, tasks, watchdog, restart, descriptor and OOM settings are
  applied;
- (r) `systemctl reload` (P1.4.6): with a valid file it applies the new
  log level, the main pid and `NRestarts` stay, the unit stays active,
  the journal has the reload lines and `ctl status` counts the reload;
  with an invalid file `ctl config check` exits 8, `systemctl reload`
  still exits 0 (`ExecReload` only sends SIGHUP, so systemd cannot know
  the agent refused the file), the journal names the key and line, the
  status text says the reload failed, `ctl status` counts the failure
  and the agent keeps running on the old configuration; then the
  original file reloads;
- (f) after `kill -9` systemd restarts the agent and the new socket
  answers;
- (g) after `kill -STOP` the watchdog kills and restarts it;
- (h) an unknown config key: exit status 3, the unit is failed and not
  restarted, the journal names the key and line;
- (i) `systemctl stop`: exit status 0 in time, socket gone, and systemd's
  debug log shows `WATCHDOG=1` keep-alives and `STOPPING=1`;
- (j) `systemctl enable` creates the `multi-user.target` wants link; the
  unit is ordered after `basic.target`, before
  `systemd-user-sessions.service`, with no network ordering;
- (k) a minute idle with the watchdog active: no restart; CPU and memory
  from the cgroup.

Each check prints PASS or FAIL with its evidence; the script exits 1 if
any failed and always ends with the last 50 journal lines of the unit.
It does not reboot (the runner has one SSH session): a boot with nobody
logged in is P5.3.6's acceptance.

From the repository root, after a release build:

```sh
cargo build --release --locked -p antimalware-agent -p antimalware-ctl
B="${CARGO_TARGET_DIR:-target}/release"
sh scripts/vm-test.sh rocky9 "$B/antimalware-agent" "$B/antimalware-ctl" \
    packaging/antimalware-agent.service packaging/agent.toml \
    tests/integration/systemd-unit.sh -- sh systemd-unit.sh
```

About 110 s per entry with KVM, boot included. The binary needs glibc
2.34, so it runs on every matrix entry. Results of the first run
(2026-12-13): 13 PASS on all six entries, systemd 249 (Ubuntu 22.04) to
262 (Fedora 45); the watchdog restarted a stopped agent after 12 to 13 s
(10 s timeout plus the 2 s restart delay). With the reload checks
(P1.4.6, 2026-12-13): 16 PASS on rocky9 (systemd 252), ubuntu2204
(systemd 249) and fedora (systemd 262).

## exec-spike.sh

P1.1.1: checks that the object's SHA-256 equals the one passed from the
host and that `/sys/kernel/btf/vmlinux` is readable, then runs the
`exec_spike` example of `crates/sensor-linux`. It loads the `exec-spike`
eBPF object (`scripts/ebpf-build.sh`), attaches it to
`sched/sched_process_exec`, starts one `/usr/bin/sleep 2` as uid and gid
65534 (no shell) and checks that exec's record: shim read status, pid,
parent pid, real uid against the `Uid:` line of `/proc/<pid>/status`
(nonzero, no privilege), start time as the 10 ms process key against
`/proc/<pid>/stat`, and `comm`. A missing record, missing `/proc` data, a
malformed record or any ring drop fails. Read-only.

The object and the reader come from two different target directories on
disk, never from the repository: the eBPF build's (`CARGO_TARGET_DIR` of
`ebpf-build.sh`) and the host build's (AGENTS.md section 10). From the
repository root:

```sh
EBPF_DIR=<CARGO_TARGET_DIR used by scripts/ebpf-build.sh>
HOST_DIR="${CARGO_TARGET_DIR:?see AGENTS.md section 10}"
cargo build --release --locked -p antimalware-sensor-linux --features exec-spike --example exec_spike
OBJ="$EBPF_DIR/bpfel-unknown-none/release/exec-spike"
SHA=$(sha256sum "$OBJ" | cut -d' ' -f1)
sh scripts/vm-test.sh rocky9 "$OBJ" "$HOST_DIR/release/examples/exec_spike" \
    tests/integration/exec-spike.sh -- sh exec-spike.sh "$SHA"
```

P1.1.2 loads the same object, not a rebuild: compute `SHA` once and keep it
with the results.

Result of the first run (2026-12-15, branch commit 9be9925): rocky9, kernel
5.14.0-741.22.1.el9_9 (Rocky Linux 9.9), image sha256
`4f88f4209de50813d8054ab97309e7169a580206a0c4ea04f375d36c4846d50e`
(`--pin`, signature good), KVM, `--check`, 17 s. Object
`e0d24baee9c15b46ae5f91a4c413fa13b125ca5d79fd1aec40b037a092c51bd9` (built
from 7134e90 with nightly-2026-11-01 and bpf-linker 0.13.0; four CO-RE
records in `sched_process_exec`), debug reader. The verifier accepted the
program, including the bpf-linker `memset` subprograms. One record read, no
malformed records, no drops; every check passed: read status 0, pid, parent
pid, uid 65534 (real uid of the child), start time 1261 ticks from
`start_boottime` 12614331133 ns, `comm` `sleep`. The loader warned
`weak version 'GLIBC_2.39' not found` (binary built on a newer glibc,
P5.3.5); harmless. Run it with `--cache` pointing at a task-only directory
holding a link to the verified image, so a checksum mismatch cannot replace
the shared cache.

Limits of this result: one kernel (the oldest of the matrix), one benign
exec, a debug reader; the drop counter was only seen at zero; uid is the
real uid, not the effective one. Correct values on a kernel whose
`task_struct` layout differs are P1.1.2's acceptance, with the same object.

P1.1.2 (2026-12-15): the same object and reader (SHA-256 checked before the
run) on fedora, kernel 7.2.11-300.fc45 (Fedora Linux 45), image sha256
`50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0`
(`--pin`, signature good), KVM, `--check`, 18 s: one record, no malformed
records, no drops, all six checks passed. The four relocated
`task_struct` fields sit 72 bytes later in the Fedora kernel's BTF than in
the object's build-time BTF, so the reads were relocated. Details and
limits: [../../docs/research/2026-12-15-ebpf-core-kernel-matrix.md](../../docs/research/2026-12-15-ebpf-core-kernel-matrix.md).

## exec-sensor.sh

P1.3.1: the production process sensor end to end. Refuses to start
without `--in-disposable-vm` (before any side effect), then checks root
and kernel BTF. Runs the release agent (built with the
`require-exec-sensor` feature, `crates/agent` README, "Process sensor")
on a private configuration in a temp directory (state directory, control
socket, empty rule directories), checks that its startup line names the
expected object digest and that `sensor.process.attached` becomes 1,
starts `antimalware-ctl events tail --kind process.exec --json` and
proves the stream live before measuring: `control.subscribers` reaches
1 and a canary exec with a per-run marker shows up (both bounded). Then
it starts benign commands; every event is matched by its subject's
process key (the key that directly follows the event kind, never a bare
pid elsewhere in the line), plus the known parent and the per-run marker
where the process is gone:

- `/bin/sleep 57` (stdin `/dev/null`, stdout and stderr a file): key,
  parent key, the four uids, name, session id, has-terminal value, argv
  and stdio `other`/`file`/`file` against `/proc`. The exe's path,
  `stat` device and inode and backing filesystem (`findmnt`) are
  printed; the event's `exe_id` and `exe` are compared with them: equal
  is PASS, an exe path left out or a device number that differs from
  `st_dev` with the same inode is GAP (documented limits), any other
  value is FAIL (wrong attribution).
- `/bin/true <marker>`, which exits at once: an event with this script
  as parent, its argv and name; an exe path, if any, must be
  `/bin/true`'s (absent is expected).
- `/bin/sleep` with stdin from a pipe: stdin `pipe`.
- `sh -c 'exec /bin/sleep 59'`: exactly two events with one key, the
  first the shell (argv, name, exe path the resolved shell or absent),
  the second sleep (argv, name, exe path the running exe or absent).
- `/bin/true <marker> <9000 bytes>`: argv cut and flagged, the marker
  kept.

Then `sensor.process.records.malformed`, `records.no_key`,
`lost.ring`, `lost.assembly` and `shutdown.backlog_unknown` must be
0 (all counters are printed). Every wait is bounded; every background
process is recorded as it starts and stopped and reaped on every path,
and the temp directory is removed. Only children not yet reaped are
ever signalled (an unreaped child keeps its pid), and a child leaves the
list in the step that reaps it, so no signal can reach a reused pid. Exit status: 0 all PASS, 3 only GAPs,
1 any FAIL or failed precondition, 2 usage. A GAP is not a pass.

The matching helpers are in `exec-sensor-lib.sh`;
`sh tests/integration/exec-sensor-lib-test.sh` checks them on
hand-written lines (a pid that is only a parent, another kind, a reused
pid, a wrong parent start, a wrong exe, a missing exe, cut argument
lists) and needs no agent, root or kernel.

`exec-sensor-mismatch.sh` (same disposable guest, before or after the run
above) is the negative check of the object/reader match: an agent built
with the current reader and an exec-sensor object of record layout
version 1 must start, refuse the object before attaching (the log names
both record sizes), show `sensor.process.attached` 0 with `built_in` 1,
record the process sensor as failed and store exactly one
`agent:sensor-failed` alert (`ctl alerts list --json`). A startup that
fails for any other reason is a FAIL. The agent is a test-only build,
never shipped, in its own target directory:

```sh
ANTIMALWARE_EXEC_SENSOR_OBJECT=<version-1 object> \
ANTIMALWARE_EXEC_SENSOR_SHA256=<its SHA-256> \
CARGO_TARGET_DIR=<separate target> \
    cargo build --release --locked -p antimalware-agent --features require-exec-sensor
cp <separate target>/release/antimalware-agent <dir>/antimalware-agent-mismatch
sh scripts/vm-test.sh rocky9 <dir>/antimalware-agent-mismatch "$B/antimalware-ctl" \
    tests/integration/exec-sensor-mismatch.sh tests/integration/exec-sensor-lib.sh \
    -- sh exec-sensor-mismatch.sh --in-disposable-vm <version-1 object SHA-256>
```

Not covered here: sockets on stdio (needs a client tool in the guest),
btrfs or overlayfs layouts the guest image does not have (no disk or
mount is changed), drops under load (P1.5.1).

From the repository root, with the object built and its SHA-256 recorded
(`crates/sensor-linux-ebpf` README):

```sh
OBJ=<exec-sensor object from scripts/ebpf-build.sh exec-sensor>
SHA=$(sha256sum "$OBJ" | cut -d' ' -f1)
ANTIMALWARE_EXEC_SENSOR_OBJECT="$OBJ" ANTIMALWARE_EXEC_SENSOR_SHA256="$SHA" \
    cargo build --release --locked -p antimalware-agent --features require-exec-sensor
cargo build --release --locked -p antimalware-ctl
B="${CARGO_TARGET_DIR:?see AGENTS.md section 10}/release"
sh scripts/vm-test.sh rocky9 "$B/antimalware-agent" "$B/antimalware-ctl" \
    tests/integration/exec-sensor.sh tests/integration/exec-sensor-lib.sh \
    -- sh exec-sensor.sh --in-disposable-vm "$SHA"
```

Repeat on `fedora` with the same binaries. Record with the results the
git revision and working diff the binaries were built from, the object
and binary SHA-256 values and the image identities.
