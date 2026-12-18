# Process sensor and console refresh costs

- Date: 2026-12-18
- Task: P1.5.1, P1.5.8
- Status: complete

## Question

How close does the current Linux process pipeline come to the
[section 8 budgets](../PLAN.md#8-performance-budgets-and-efficiency-design),
with no console and with one five-second status and observations reader?

## Summary

- The highest idle window average was 0.149% of one core
  (budget <1%). The largest median build overhead was +3.57% (<5%).
- All 3,200 expected alerts arrived. The highest per-run p99 was 5.44 ms
  (<100 ms). No observed queue drops; the queue never approached capacity.
- With the shipping pack, the largest recorded peak was 82.2 MiB, below
  even the typical 150 MB target. A synthetic near-limit pack reached
  286.8 MiB during startup. That is not a typical load.
- All 75 observation responses were incomplete, even without extra sleepers.
  Low CPU cost does not imply full coverage.

## Findings

Both final runs returned `result=exit:0` (Rocky 449 s, Fedora 430 s).
Pairs are **alone / refresh** except in the observations table. Normal
means the ordinary guest; +140 adds the sleepers. Values rounded after
calculation. Only runs with the driver and build inputs below are included.

### Idle and alert delivery

RSS is measured at the end of idle. The p99 columns are separate probe
runs without and with compiler load. The slowest individual alert was
10.56 ms. This single rule and one-at-a-time fixture do not measure a
burst of concurrent matches.

| Guest | Window | Idle CPU | RSS MiB | p99 ms | Build p99 ms |
| --- | --- | ---: | ---: | ---: | ---: |
| Rocky 9 | normal | 0.027% / 0.137% | 49.7 / 49.9 | 2.23 / 1.93 | 3.35 / 4.24 |
| Rocky 9 | +140 | 0.026% / 0.147% | 50.0 / 50.2 | 1.90 / 1.71 | 2.37 / 2.89 |
| Fedora 45 | normal | 0.026% / 0.144% | 50.0 / 50.6 | 2.44 / 2.63 | 5.44 / 5.09 |
| Fedora 45 | +140 | 0.033% / 0.149% | 50.5 / 50.6 | 2.38 / 3.07 | 4.96 / 4.90 |

### Build overhead

Times in run order within each condition; CPU and final RSS are medians
for the daemon. The largest increase was on Fedora with sleepers and
refresh. With only three timings per cell and noticeable variation, the
negative values are not evidence of speedup. This is a synthetic CPU and
process workload, not a distribution build or a release gate.

| Guest | Window | Off (s) | Alone (s) | Refresh (s) | Overhead | CPU | RSS MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Rocky 9 | normal | 9.386, 9.437, 9.187 | 9.241, 9.238, 9.184 | 9.588, 9.390, 9.539 | -1.58% / +1.63% | 0.369% / 0.539% | 50.1 / 50.1 |
| Rocky 9 | +140 | 8.888, 8.881, 8.884 | 8.733, 8.833, 8.836 | 8.933, 8.834, 8.839 | -0.57% / -0.51% | 0.371% / 0.533% | 50.5 / 50.8 |
| Fedora 45 | normal | 8.969, 8.930, 8.769 | 8.651, 8.856, 8.972 | 9.010, 8.785, 8.777 | -0.83% / -1.63% | 0.387% / 0.542% | 50.3 / 50.4 |
| Fedora 45 | +140 | 8.980, 8.695, 8.786 | 8.921, 8.991, 9.115 | 9.114, 9.100, 8.776 | +2.33% / +3.57% | 0.389% / 0.564% | 50.9 / 51.0 |

### Observation coverage

Here pairs mean **idle / three timed builds combined**, refresh mode only.
All these reads offered 128 keys. Both normal guests already exceeded the
cap, so this is not a comparison with a small, uncapped process list.
Across all workloads, including the separate probes and scans, 75 pairs
succeeded, none failed or returned stale data, 14 samples repeated within
workloads, and 75 reported incomplete coverage. Fewer gaps on a different
rotation do not establish better coverage.

| Guest | Window | Reads | Eligible | Repeated | Process gaps | Socket gaps |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Rocky 9 | normal | 6 / 6 | 137–138 / 137–140 | 2 / 0 | 601 / 600 | 723 / 669 |
| Rocky 9 | +140 | 6 / 6 | 277–278 / 264–267 | 2 / 0 | 286 / 258 | 348 / 294 |
| Fedora 45 | normal | 6 / 6 | 137–138 / 137–140 | 2 / 0 | 595 / 594 | 893 / 867 |
| Fedora 45 | +140 | 6 / 6 | 277–278 / 267–271 | 2 / 0 | 329 / 257 | 557 / 414 |

### Exec pressure and queue loss

Counter deltas across the 64 monitored windows: 113,548 accepted and
consumed on Rocky, 113,573 on Fedora. No changes in queue refusals,
evictions, process drops, ring or assembly loss, malformed or missing-key
records, count-read failures, alert store refusals/failures, publication
failures or alert subscriber losses. No backlog at the ending snapshots. This
cannot count hooks never invoked or prove complete capture. The largest
queue high water was 17 of 16,384 events. The following rows cover only
the argument floods; both rates and charged bytes are for the mixed stream.

| Guest | Bytes/arg | Consumed | Events/s | Bytes/event | Queue peak | Peak MiB |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Rocky 9 | 1 | 24003 / 24015 | 4410 / 4250 | 3332 / 3331 | 12 / 14 | 76.6 / 78.9 |
| Rocky 9 | 32 | 24003 / 24015 | 4227 / 4147 | 5977 / 5975 | 16 / 15 | 69.4 / 67.4 |
| Fedora 45 | 1 | 24003 / 24009 | 8988 / 8817 | 3332 / 3331 | 17 / 14 | 78.9 / 78.9 |
| Fedora 45 | 32 | 24003 / 24009 | 8603 / 8821 | 5977 / 5976 | 13 / 15 | 69.6 / 69.6 |

### Pack and scanner memory

MiB, whole daemon. First four numeric columns use the shipping pack; the
last two use the padded pack. The scan peak is the cumulative high water
after scanning, not memory attributable solely to YARA. Refresh starts
at workload time, **after** pack load in both cases. The padded peak was
already reached at startup, numerically below the [unit's](../../packaging/syte-agent.service)
320M high threshold but not proof of headroom: cgroup accounting also
includes page cache, and this test did not apply the service limits.

| Guest | RSS before | Startup peak | Scan peak | RSS after | Padded startup | Padded peak |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Rocky 9 | 47.6 / 47.7 | 53.7 / 54.4 | 79.9 / 80.1 | 48.0 / 48.3 | 284.9 / 286.8 | 284.9 / 286.8 |
| Fedora 45 | 49.9 / 47.1 | 61.3 / 58.7 | 82.2 / 79.5 | 50.3 / 47.6 | 285.3 / 285.8 | 285.3 / 285.8 |

## Follow-up

Repeat on a small uncapped process list. Exercise queue saturation,
concurrent `try_send` latency, fork eviction and rule/allowlist fan-out
separately. No live file or connection sensors, fanotify permission
decisions, protect-mode cache misses or isolated scanner child were tested:
[those paths are not implemented](../status/REMAINING.md). Repeat with
the packaged service and those loads for P6.4.1. No budget change follows
from these two guests.

## Method

Reproduce with the [integration commands](../../tests/integration/README.md#core-performancesh).
These are guest measurements from the [driver](../../tests/integration/core-performance.py)
and [KVM wrapper](../../tests/integration/core-performance.sh), not estimates
from the [standalone sampler](../architecture/LINUX-SENSORS.md) or a test
sensor. No host installation, systemd service, graphical client, action or
rule tuning. One x86-64 guest at a time, 2 vCPUs, 4 GiB, disposable overlay,
`--check`, pinned image, vendor checksum and signature verification by
[vm-test.sh](../../scripts/vm-test.sh). The guest installs its own build
tools before warm-up; those packages can change even with a pinned image.

### Inputs

Release profile, `--locked`, source `e5978c24e1a1d5d6963507381f510184c26a9260`,
Rust 1.100.0, `require-exec-sensor`, nightly-2026-11-01 for the CO-RE object,
Clang/LLVM 21.1.8, libbpf headers 1.6.3, bpftool 7.7.0, bpf-linker 0.13.0.
SHA-256 of the inputs (local test builds, not release assets):

```text
2e6682a9831ca9449c300d2102be22a8d7fc5caf9fbf015dc5c59182f92542df  exec-sensor
3b7ea8d796961060b414dd7f312f945b68dba96ea5ad1ba3b0ffc13ec33e8447  syte-agent
0534c7117e578d1224515995c45b04353168f65273fc3aa30fbfec5b4161a45e  syte-ctl
0f201583e8ba9ec3c9e60e86d26ba5ec3c93eb8a90090616be68c8eb6951d60b  pack.manifest
cde112cb2f239cab0e18a86be314b4c7f8bf3a3363ca72bc8c2e59498f36ac02  core-performance.py
```

Guest inputs from the runner and tool version output:

- Rocky Linux 9.9, `5.14.0-741.22.1.el9_9.x86_64`, rustc 1.97.1,
  Make 4.3, Python 3.9.25; image SHA-256
  `4f88f4209de50813d8054ab97309e7169a580206a0c4ea04f375d36c4846d50e`.
- Fedora 45 Cloud, `7.2.11-300.fc45.x86_64`, rustc 1.100.0,
  Make 4.4.1, Python 3.15.0; image SHA-256
  `50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0`.

Each start uses a fresh store, private control socket, audit mode, default
queue bounds and one [verified pack](../../rules/pack.manifest). The driver
waits for exec, fork **and** exit attachment, checks the embedded digest,
loaded manifest and store, waits for seeding and a [process-view update
interval](../../crates/agent/README.md), then takes status snapshots around
each sample. A ready log alone isn't proof of coverage.

### Workloads

- **Idle and builds.** Measure idle for 27 seconds. Separately, after one warm-up,
  force Make to recompile 256 Rust libraries with two parallel jobs, each
  `rustc -O` compiling 128 generated integer functions. Time the build,
  including launching refresh where enabled, but not daemon setup or
  teardown. Three repetitions per mode, rotating
  `off` (no daemon), `alone`, `refresh` so each occupies every position.
  Report `100 × (median monitored / median off − 1)` per window. Use fresh
  daemons for timed builds. No alert probes in those timings.
- **Reader.** Repeat with normal guest activity and with 140 extra sleeping
  processes present before startup. In refresh mode a root CLI client
  requests `status` then `observations` immediately and at five-second
  intervals during each workload. Each workload starts a new schedule.
  The [sampler](../../crates/agent/src/control/observe.rs) caches starts
  less than five seconds apart, including across workload boundaries.
  Repeats count identical `observed_ns` within one workload. Errors count
  failed or timed-out request pairs. [Gap counters](../../crates/ctl/README.md#process-observations)
  count causes, not distinct processes. They include repeated responses.
- **CPU and memory.** Divide the sum of daemon thread runtime deltas
  ([schedstat field 1](https://docs.kernel.org/scheduler/sched-stats.html),
  ns) by monotonic wall time. Check initial thread IDs survive; new
  threads start at zero. This excludes threads absent at both ends,
  client CPU and kernel work charged to other tasks. Build wall time
  includes these costs. Report [approximate process RSS and lifetime peak](https://man7.org/linux/man-pages/man5/proc_pid_status.5.html)
  (`VmRSS` and `VmHWM`, KiB converted to MiB), not cgroup charges. The
  typical budget of 150 MB is 143.05 MiB.
- **Delivery.** After idle, test with and without a simultaneous build.
  For each of 200 sequential matches, an unprivileged Bash waits on a
  private FIFO and receives only EOF, as in the [benign scenario](../../tests/scenarios/LNX-EXEC-0004.sh).
  Match the PID and `LNX-EXEC-0004` on a subscribed `alerts tail --json`.
  Subtract `ts_mono_ns` from `CLOCK_BOOTTIME` immediately after reading
  the line, before JSON decoding. The [hook](../../crates/sensor-linux-ebpf/src/exec_sensor.rs)
  records boot time and the [alert inherits the trigger timestamp](../../crates/agent/src/alerts/tests.rs).
  This includes storage, publication, CLI and reader scheduling. Missing
  or mismatched alerts fail the run. Report nearest-rank p99 (198th of
  200); wait 30 ms between probes. These are not idle CPU samples.
- **Pressure.** Four concurrent producers each launch `/usr/bin/true`
  2,000 times, with 256 one-byte or 32-byte arguments including argv[0].
  The latter fills both [argv limits](../../crates/common/src/limits.rs),
  not every possible metadata field. Read the [queue counters](../../crates/agent/src/queue.rs)
  before and 250 ms after each workload. Divide consumed events by workload
  time for an approximate delivered rate, not maximum capacity. The counts
  include fork, exec, exit, status probes and guest activity, including
  drain time. `bytes_accepted / accepted` is the mean charged size of this
  mix, not an allocator measurement or exec size alone.
- **Pack and scan.** From a fresh start, record RSS and high water before
  and after one 32 MiB zero-file scan. A `.sh` suffix makes this a
  [YARA target](../architecture/YARA.md#4-target-selection), not just
  a hash check. Require a clean result, all bytes
  read, 311 IOC hashes and 67 YARA rules. The [scanner](../../crates/agent/src/control/scan.rs)
  is a thread, not yet a separate child. Repeat with a disposable v5
  manifest adding four 63 MiB FIM comment files to the 342,666 inventoried
  bytes. This exercises 252.33 MiB of the [256 MiB raw limit](../architecture/PACKS.md):
  FIM bytes are verified but not parsed. It does not simulate 252 MiB of
  compiled rules. For short scans refresh means a single request pair.
