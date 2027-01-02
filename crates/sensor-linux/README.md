# crates/sensor-linux

Userspace Linux telemetry: eBPF process events, outbound TCP attempts,
separate TCP transition observations, opt-in TCP lifetime metadata and
bounded procfs reads.
See the [remaining sensors](../../docs/status/REMAINING.md) for planned coverage.

Interfaces and limits:

- `procfs`: two walks. The full inventory, `procfs::walk(Path::new("/proc"))`,
  returns one record per process read (key, `ProcessSnapshot` fields, `Exec`
  fields including what standard streams 0 to 2 are connected to,
  kernel-thread and zombie flags, executable mappings), TCP and UDP
  socket holders matched in the reader's network namespace, and counters
  of what was skipped or cut. Neither walk is atomic. An exec can change
  fields without changing the process key.
  - `procfs/parse.rs`: pure parsers for `stat`, `status`, `cmdline`,
    `cgroup`, `mountinfo`, tty numbers and the snapshot fileless hint.
    Both walks use the ` (deleted)` suffix unless the literal path resolves
    to the same file; `/memfd:` selects `memfd` among those hints. Even
    missing identity can leave a hint. Neither walk proves zero links at
    exec or emits a `process.exec` event.
  - `procfs/maps.rs`, `procfs/net.rs`: `maps` lines; fd socket links,
    `/proc/net/{tcp,udp}{,6}` rows and `/proc/net/unix` inodes.
    `SocketRecord.tcp_state` maps Linux TCP codes 1 through 13 to
    `ObservedTcpState`. UDP and unknown codes give `None`. The separate
    `listening` flag still includes UDP sockets without a peer. A holder
    proves neither direction, bytes transferred nor the outcome of a
    `net.connect` attempt.
  - `procfs/stdio.rs`: the standard-stream rule (fd link text, then the
    file type for paths, and the socket family from the `/proc/net`
    tables: `net_socket`, `unix_socket` or `socket` when unknown).
  - `procfs/walk.rs`: the walk, records and counters.
  - `procfs::walk_seed(proc_root, cancelled)` (`procfs/walk/seed.rs`): for
    daemon lineage only, after the initial pid and time namespace checks
    and confirmed exec attachment. Returns keys, snapshots, exec facts
    and zombie flags in pid order. The consumer skips leaders seen in `Z`
    at either `stat` read, even if other threads are alive. Reads only
    standard descriptors (`StdioKind::Socket` for any socket), no network
    tables or mappings. The 8 MiB estimate pays for 4096 slots, parent
    indexes, retained heap and 1 MiB of read scratch, excluding allocator
    overhead. At the first excess process, byte charge or root entry
    (32768 entries), `SeedSnapshot.limit` identifies the cut; counters cover
    only the prefix examined. Cancellation between entries or in the join
    discards the result (`Ok(None)`); it cannot interrupt a blocked syscall.
  - `procfs::observe(proc_root, keys, cancelled) -> Option<Observations>`
    (`procfs/observations.rs`): one read-only sample of up to 512 supplied
    process keys, in input order, duplicates skipped. The agent supplies
    its trusted proc root and known keys after pid and time namespace
    checks. No scheduler, cache, IPC, proc-root enumeration or startup
    walk here.
    - The agent supplies keys from its bounded `processes.list` projection,
      not the whole tree or a fresh census. Authorized `observations` readers
      share one worker and one refresh at a time, at most one start per 5 s.
      No reader, no refresh. The 2 s deadline runs from the initiating
      request. A blocked syscall can outlast cancellation; no overlapping
      retry starts. A missed refresh leaves the prior sample stale or the
      answer `unavailable` if none exists.
    - `Some` may be partial; preserve both gap counters. `None` means
      cancellation, not a partial or empty sample. The agent checks again
      at publication and discards late results.
    - Both `stat` reads must match pid and start tick and a non-exiting
      process. Use deltas of `cpu_ticks` (user + system, `USER_HZ` per
      second) for the same full key only. RSS is field 24 times the host
      page size. The cgroup v2 service component is a display hint. Exe
      metadata brackets readlink with device and inode checks. The sampler
      reads no binary contents, argv or environment. Separately, the agent
      can read eligible host executables for dpkg checksum comparison during
      the same refresh, then append independent TCP and optional UDP history.
    - `session_id` is a positive kernel session ID stable across both
      `stat` reads, not a login identity. `net_namespace` is the device
      and inode of `ns/net` when both reads agree.
    - Read at most 32768 fd links across the sample: a shared budget, so
      one process may hold many descriptors; an entry past it is a
      `limited` gap. Retain at most 4096 distinct holder/inode pairs
      across the sample. The agent’s namespace gets first use of descriptor
      and table budgets. Read its tables from `/proc/net`. For other
      namespaces, check a holder’s key and namespace immediately before
      and after reading `/proc/<pid>/net`. On identity failure try the
      next holder. All attempts share 256 KiB per TCP/UDP IPv4/IPv6 table
      name across namespaces.
      Recheck each holder’s key, namespace and descriptor inode (up to
      4096 extra fd link reads). Match only complete,
      unambiguous rows. Shared sockets can have several holders. A socket
      from another namespace may be missed. No probes or traffic history.
      A holder in no table is a gap (`unmatched`) unless sockfs names its
      protocol `UNIX*` or `NETLINK` (`system.sockprotoname`, rechecked
      against the descriptor's inode): local IPC is not listed.
    - A kernel thread (`PF_KTHREAD` in stat) has no executable: no exe
      read and no gap.
    - `gaps.is_partial()` reports process and field gaps. Also check
      `socket_gaps.is_partial()` for sockets. Missing, denied, malformed,
      changed, unmatched and cut reads are not proof of inactivity. Even a
      clean sample is not atomic: same-tick pid reuse, exec, inode reuse
      and changes between reads remain possible. Never use it to enforce.
    - Two 4 KiB stat reads and one 8 KiB cgroup read per key, plus up to
      two more stat reads per key tried as a foreign table provider. Allow
      one overflow byte per bounded file read (one per table name).
      Retain at most 512 paths of 4096 bytes and service labels of 255
      bytes. Only one table buffer at a time; its index contains only
      requested inodes. These bounds exclude allocator overhead, directory
      buffering, separate package checks and time blocked in a syscall.
  - `procfs/limits.rs`: every read limit.
  - `procfs/mod.rs`: the process-key start-time conversion shared with the
    live sensors (`start_ns_from_ticks`, `start_ns_from_boottime`).

- `exec` (P1.3.1): converts one production exec record into the process
  key, snapshot and `Exec` payload of a `process.exec` event, with
  `ts_mono_ns` on `CLOCK_BOOTTIME` (LINUX-SENSORS.md, live exec records).
  - `exec/enrich.rs`: the exe path from `/proc`, kept only when `stat`
    (before and after) shows the key's start time and the exe file is the
    record's (device and inode). If a rapid exit or another gap leaves no
    resolved path, `into_event` passes the captured filename, if any, as
    `Exec.requested_path`. This unverified hint never supplies `exe`.
    `Exec.fileless` requires `exe_nlink` to be zero in the exec record,
    zero links before and after enrichment, and matching pinned link text.
    An executable unlinked only after exec does not qualify. `memfd` needs
    the private shmem device; `deleted` requires ext2/3/4, XFS or verified
    Btrfs and excludes ambiguous anonymous files. A name alone never
    suffices. Early exits, later execs or busy drains can cost both fields.
    `enriched` counts successful lookups before the later-exec check.
    No cwd: `/proc` shows only the current one.
  - `exec/sensor.rs`: `ExecSensor`, the `Sensor` that loads the
    `exec-sensor` object from bytes the caller trusts, waits on its main ring
    (`poll`, at most 100 ms) and reads at most 256 main records per pass,
    including rejects. Fork, exec, exit and connect stay in reservation order through
    exec enrichment and the shutdown drain (attempt every detach first;
    at most 65536 records, stopping at an exec layout mismatch). A fork
    flood can cost exec records on this shared 4 MiB ring. Registration
    requires an embedded object, passing both namespace checks and no
    known missing BTF or ring buffer support; `ring_buffer_supported`
    is the agent's ring buffer probe (aya's map feature probe, root only).
  - Exec is required. The reader tries fork, exit and connect
    independently; a missing map or program, verifier rejection or attach failure
    does not stop exec. Object-wide load or relocation failure and a known
    incompatible exec layout are fatal. `kinds()` lists possible events,
    not coverage. `ExecSensor::on_attach` reports the optional attempts once exec
    is ready. `ExecCounters::snapshot().attached` is for exec alone;
    `ExecCounters::lifecycle()` gives the fork and exit gauges, losses and
    filters and `ExecCounters::connect()` those of connect
    (`exec/sensor/records.rs`). Kernel counters are sampled once a
    second and at shutdown; failed reads retain the last values. Runs
    skipped by the kernel before a program executes are not measured.
  - `ExecCounters::successes` reports queue admissions by kind and new
    TCP transitions separately. Replaying a retained transition or retrying
    publication of an older snapshot does not advance the flow check.

- `connect` (P2.2.1): converts one connect record into a `net.connect`
  event: the connecting task's process key and remote address at `SYN_SENT`,
  no outcome, packet evidence or local address.
- `exec/sensor/flows.rs`: independently drains up to 32 `FLOW_EVENTS`
  records per live pass. `ExecCounters::recent_flows()` returns up to 64
  `TcpFlow` observations, newest transition first. A match needs the same
  raw lifetime, process key, attempt timestamp and peer; no holder join.
  `flow_counts()` returns `[available, established, closed, failed, missed,
  lost, invalid]`. Availability requires the live connect hook and flow maps;
  older objects can provide attempts alone. Failure means an explicit
  `SYN_SENT` to `CLOSE`, a subset of closes. Optional socket byte counters
  belong to the socket at close, not necessarily the connecting process.
  `invalid` includes failed flow counter reads, separate from the main
  reader's `count_read_failed`. Missing transitions and uncounted LRU
  evictions prevent complete accounting. No flow enters the event stream.
- `exec::ExecSensor::with_network(NetworkOptions { udp, accounting, events }, tx)`
  takes a bounded `SyncSender<syte_common::NetworkFact>`. Call it only with
  `network_monitor` enabled. `exec::NetworkOptions` defaults all additional
  permissions off. `udp` requires `udp_monitor`; `accounting` requires
  `network_accounting`. Set `events` for ordered TCP listen, accept and
  close events. Gate detection independently. Never add legacy packet or
  `FLOW_EVENTS` samples to these facts.
  The reader checks boot and wall clocks, validates each common fact, uses
  `try_send`, and returns to the main ring after at most 32 records from
  each optional ring, even when rejecting records. `TcpFact::into_network`
  and `UdpFacts::into_network` return `None` for unrepresentable evidence.
  Socket keys use the socket namespace and disjoint lifetimes: TCP serials
  have the high bit clear; UDP sets it on kernel cookies that fit in 63 bits.
  Keep one TCP/UDP sensor load per agent run. `ExecCounters::disable_network()`
  permanently revokes both optional streams, `disable_udp()` just UDP and
  `disable_accounting()` just byte counters, also in the programs at the
  next pass. Without accounting, `set_dns_lengths(true)` requests only
  UDP/53 send lengths in the programs. A failed scope update drops UDP links.
  `udp().complete_through()` is a provisional boot-time watermark after an
  empty drain and successful count sample, allowing 500 ms for hooks in
  flight. `udp().late` counts records discovered at or before an earlier
  watermark. These are still offered to the sink and also increment
  `backlog_unknown`: invalidate prior DNS caller proof on every increase.
  Invalidate queued facts, events and downstream state separately on scope
  changes; an in-flight send can race revocation. Restart to expand scope.
- `exec/sensor/tcp.rs`: `ExecSensor::with_tcp(options, tx, Some)` opts into
  `TcpFact` delivery on a bounded `SyncSender`. Instead of `Some`, a bounded
  conversion can return `Option<T>` for a shared sink. `TcpOptions` permits
  `accounting` (caller deltas and cumulative socket bytes) and `events`
  (ordered `net.listen`, `net.accept`, `net.close`) separately, both false
  by default. No additional
  `net.connect` is emitted. Up to 32 records per pass, including rejects;
  the separate evidence ring has no ordering guarantee relative to events.
  Never interpret absence of a close as proof that a socket is still open.
  `TcpFact::caller()` distinguishes the verified caller from an originator
  on a later observation. `TcpFact::delta` is a successful operation by
  the observed caller, even on a shared socket. `bytes` instead measures
  cumulative socket counters and cannot name a sender. `net.close` carries
  no process. Namespace is the socket's; cgroup is the caller's at the
  operation. No payload or inferred container, interface or delivery.
  `ExecCounters::tcp_status()` reports individual hooks, known losses,
  sink refusals and unresolved associations after verified detach. Missing
  hooks (including older objects) do not disable the legacy sensor.
  `disable_tcp()` revokes delivery permanently for this run; the reader
  detaches on its next pass. Consumers must also invalidate their queues.
  [Kernel hooks and sampling limits](../sensor-linux-ebpf/README.md).
- `exec/sensor/raw.rs`: the daemon's separate `raw_network` sensor requires
  `network_packets` and `network_monitor`. `Reader::prepare` uses the same
  verified object, retaining only the two [raw hooks](../sensor-linux-ebpf/README.md)
  and their private maps. Both hooks must attach; missing either, an older
  object or an unreadable counter fails this sensor, not the process sensor.
  `enable` scopes collection to the verified host network namespace. A
  policy generation change discards the ring. The daemon admits up to 64
  records per 100 ms pass, including rejects, under its consent barrier.
  Records older than five seconds, bad clocks and unrepresentable interface
  names are rejected. Positive losses enter network ring, invalid and queue
  gap counters. The events enter the normal sensor pipeline, not socket
  history. Creation does not prove a packet was received or inspected.
- `exec/sensor/udp.rs`: `ExecCounters::udp()` gives attached and failed
  masks in `udp::HOOKS` order plus kernel losses, validation, rejection and
  delivery counts. A missing wrapper affects its own coverage. A successful
  operation identifies the caller, not a prior holder. Protocol release
  identifies no process. `peer_source` separates a peer named by the message
  from the destination of a connected socket, which is weaker and never
  proves who sent a datagram ([limits](../sensor-linux-ebpf/README.md)). No
  inference from a DNS name. With neither, the peer stays absent. A bind is
  neither an open nor a listener.
  `unknown_peer` counts such sends and receives, forwarded or not.
  `unrepresented` counts raw records omitted by the common schema, such as
  multicast endpoints. The lower-level `with_udp(active, publish)` opts into
  raw `UdpFacts` **including bytes** and preserves those operations for a
  bounded nonblocking callback.
  The local endpoint is a socket snapshot, possibly wildcard, not proof
  of a particular interface, route, bridge, tunnel or forwarding path.

- `lifecycle` (P1.3.2): converts one fork or exit record
  into a `process.fork` or `process.exit` event: thread records refused,
  exit status for ordinary parent reaping (group code, the leader's own
  code or a confirmed zombie leader's code) or absent.
  `RecentExits` tracks the last 4096 deaths by tgid and raw start time
  across batches and shutdown. The first record wins even if the queue
  drops it; a duplicate with a better status cannot repair it.

- `exec_spike` (feature `exec-spike`, P1.1.1 spike): checks one live exec
  record of the `exec-spike` eBPF program against `/proc`;
  `examples/exec_spike.rs` loads the object with aya and reads its ring
  buffer, in a disposable VM only (`tests/integration/exec-spike.sh`).
- `examples/exec_context.rs` (P1.3.1, std only): a test helper that
  execs a program in place as another uid and gid, or with stdin on one
  end of a local socketpair, for `tests/integration/exec-sensor-context.sh`.
- `examples/exec_lifecycle.rs` (P1.3.2, std only): joins a worker, runs
  and reaps `/bin/true`, then waits for release by the disposable guest
  harness `tests/integration/exec-sensor-lifecycle.sh`.

Dependencies: `syte-common`, the record layouts of
`syte-sensor-linux-ebpf`, `aya` (the userspace loader) and `rustix`
(`poll`, `CLOCK_BOOTTIME`, fixed-buffer `readlinkat` and the page size).

Tests: unit tests on hand-written fixture text and a fake proc tree in a
temp dir; `tests/live_proc.rs` walks the real `/proc` unprivileged.

The daemon uses the bounded
[startup seed](../../docs/architecture/LINUX-SENSORS.md#startup-lineage-p134),
not the full inventory, for lineage.
[Guest results and limits](../../tests/integration/README.md#process-lifecycle-and-exec-regression-results-2026-12-15).
Design: docs/architecture/LINUX-SENSORS.md
