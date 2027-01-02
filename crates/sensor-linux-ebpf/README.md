# crates/sensor-linux-ebpf

Kernel-side eBPF programs written with `aya-ebpf` (no_std), with small C shims for CO-RE kernel-struct reads (ADR-0010). Tracepoints first, kprobes or fentry only where needed. License `MIT OR GPL-2.0-only` (LICENSE-MIT and LICENSE-GPL-2.0 in this directory); programs declare `Dual MIT/GPL` (ADR-0009).

Programs and record layouts:

- `src/lib.rs`: `ExecEvent`, the ring buffer record layout, and its
  decoder for the host. No dependencies; host unit tests.
- `src/main.rs`: the `exec-spike` program on `sched/sched_process_exec`.
  Read-only, audit-only: writes one `ExecEvent` per exec to the
  `EXEC_EVENTS` ring buffer (256 KiB) and counts records it could not
  reserve in `EXEC_DROPS`. On the host it compiles to an empty stub.
- `src/exec.rs` (P1.3.1): the production exec record layout (`ExecHeader`
  plus file name and argument bytes, ABI version 2) and decoder. The exe
  fields include device, inode, link count and filesystem magic when read,
  plus the Btrfs subvolume device when available. `exe_nlink` zero is
  evidence only with the `EXE` flag. The program does not label an exec
  `memfd` or `deleted`: [userspace](../sensor-linux/README.md) also needs
  matching process and pinned file evidence. The tracepoint filename is
  not a resolved executable path.
- `src/exec_sensor.rs` (P1.3.1, binary `exec-sensor`): the production
  program on `sched/sched_process_exec`. Read-only, audit-only: assembles
  one record per exec in a per-CPU scratch buffer and copies only its used
  bytes to the `EXEC_RECORDS` ring buffer (4 MiB). Records not sent count
  in `EXEC_RECORD_DROPS`: index 0 the ring refused them, index 1 the
  program could not assemble them. Flags are written into the header in
  the per-CPU map value, and `exec::record_size` checks the stored lengths
  before output. Neither counter measures invocations skipped by the kernel
  or userspace losses. The filename's `__data_loc` word is read through
  the tracepoint record's BTF type
  (`trace_event_raw_sched_process_exec`), so its offset is relocated, not
  assumed. Never reads the environment.
- `src/lifecycle.rs` (P1.3.2): the fork and exit record
  layout (`LifecycleRecord`, 88 bytes, first word `LIFECYCLE_ABI`), the
  `LIFECYCLE_COUNTS` indexes (`counts`) and its decoder, with host unit
  tests.
- `src/exec_sensor.rs` also holds the P1.3.2 programs
  `sched_process_fork` (raw tracepoint) and `sched_process_exit`
  (tracepoint `sched/sched_process_exit`): one `LifecycleRecord` each to
  the shared `EXEC_RECORDS` ring. `LIFECYCLE_COUNTS` tracks known thread
  creations and non-final exits filtered before output, and records the
  ring refused per program. An exit with unknown last-thread state cannot
  establish process death. Racing final exits can yield duplicate records.
  [Guest results and limits](../../tests/integration/README.md#process-lifecycle-and-exec-regression-results-2026-12-15).
- `src/connect.rs` (P2.2.1): the connect record layout (`ConnectRecord`,
  48 bytes, first word `CONNECT_ABI`), the `CONNECT_COUNTS` indexes and its
  decoder, with host unit tests. The program `inet_sock_set_state` (raw
  tracepoint, in `src/exec_sensor.rs`) reports outbound IPv4/IPv6 TCP
  attempts entering `SYN_SENT`, not packet delivery or success. It counts
  kernel-thread attempts, unreadable records and output losses separately.
  Output skips the shared ring when more than half is unread.
  After successful output, only `CLOSE` to `SYN_SENT` with a socket
  association can start tracking in `FLOW_STATE`, a private 16,384-entry
  LRU. Recheck the key after probe-reading the value, which another CPU
  could have recycled. Tracking failure does not retract the attempt.
  Establishment and close transitions use `FLOW_EVENTS` (1 MiB); neither
  ring exposes a kernel pointer.
  `FlowRecord::decode` checks the native 88-byte `FLOW_RECORD_SIZE` layout:
  original `ConnectRecord`, `at_ns`, `established_ns` (zero if unknown),
  `sent`, `received`, flags and reserved word. `FLOW_CLOSED` marks close,
  `FLOW_FAILED` only `SYN_SENT` to `CLOSE`, and `FLOW_BYTES` both readable
  `tcp_sock` counters at close. `FLOW_COUNTS` is a per-CPU `u64` array:
  0 missed tracking, 1 ring loss, 2 invalid or unreadable. It cannot count
  every LRU eviction. Missing establishment is not a failure. Byte counts
  belong to the socket at close, not necessarily to the connecting task.
  These observations do not change `net.connect` or enter the event ring.
- `src/tcp.rs` and `src/tcp_sensor.rs`: opt-in TCP lifetime observations,
  independent of `FLOW_EVENTS` and the original connect program. `tcp_state`
  attaches to the same raw tracepoint. Outbound tracking starts on `CLOSE`
  to `SYN_SENT`; only `SYN_SENT` to `CLOSE` is explicit failure. Positive
  `sk_err` is an observed socket error, not a syscall return. Successful
  `inet_listen` and `inet_accept` returns supply the listener or new socket
  and the actual caller. A handshake is never an accept. These FEXIT hooks
  need BTF, trampolines and return/argument helpers; missing hooks leave gaps.
  A socket operation does not guarantee the caller got a descriptor. An
  already-reset socket with known endpoints can have an accept but no
  invented close. Starts exclude kernel and IO workers and unusable peers
  (including port zero). An untracked transition alone is not a known loss.
  Attempts share the legacy event's exact time and absent local endpoint.
  When already bound, the local endpoint stays in the association for
  later transitions even if the socket has lost its port by failure.
  `TCP_STATE` is an unpinned, userspace-unreadable, preallocated 16,384-entry
  hash, not an LRU. `TCP_BUSY` (4,096 entries) provides a nonblocking
  exclusive claim by socket key during reads and mutations; no map slot
  pointer survives the claim. Contention or exhaustion counts as a miss.
  Transfers recheck the lifetime after reading fields. Full state maps
  refuse new associations. `TCP_EVENTS` (1 MiB) carries only
  120-byte `TCP_ABI` records, with socket namespace inode, a per-load serial
  (per-CPU sequence plus CPU, high bit clear), caller key, optional cgroup,
  boot times and IPv4/IPv6 endpoints. No interface or container is inferred.
  With accounting and `TCP_POLICY.DELTAS`, each positive `tcp_sendmsg` or
  `tcp_recvmsg` result on a verified tracked file socket can produce a
  `TRANSFER`. `SENT` or `RECEIVED` identifies the one measured field and
  the caller and cgroup **at return**, not the earlier connector/acceptor.
  Half-close permits further reads. Connection direction does not change
  for a read or write. Only these FEXIT hooks count, not also their
  IPv4/IPv6 wrappers or locked callees.
  They require function argument helpers. `tcp_recvmsg` flags are argument
  4 (zero-based) on the [six-argument prototype](https://raw.githubusercontent.com/torvalds/linux/v5.14/include/net/tcp.h),
  and argument 3 on the [five-argument](https://raw.githubusercontent.com/torvalds/linux/v6.12/include/net/tcp.h)
  and [four-argument](https://raw.githubusercontent.com/torvalds/linux/v7.2/include/net/tcp.h) prototypes.
  Unknown arities count as read errors. No peeks, error queue, truncated
  reads, workers, pre-attachment sockets, EOF or guessed requested sizes.
  Paths bypassing these hooks (e.g. splice reads) are not measured.
  `TCP_BUDGET` limits deltas to a 256-operation burst then 4,000/s per CPU;
  deltas also yield above half of `TCP_EVENTS` unread. Both refusals count
  as `LOST`. Deltas never enter the ordered process ring.
  Older accounting readers without `DELTAS` receive a socket counter sample
  instead, at most once per second per CPU and serial bucket (256 buckets);
  collisions can defer samples. In both modes establishment and terminal
  reads are independent cumulative `BYTES` records, not caller transfers.
  A readable establishment gives a baseline; an accept alone does not.
  With event output enabled, listen, accept and close also use the ordered
  process ring while at most one quarter is unread. `TCP_COUNTS` separates
  admissions, removals, refusals, known misses, invalid transitions, each
  ring's losses, field read failures and filtered starts.
- `src/udp.rs`, `src/udp_sensor.rs` and `shim/udp.c`: optional IPv4 and
  IPv6 UDP socket operations on `inet{,6}_*` wrappers, independently
  attachable. FEXIT observes successful protocol creation, bind, send and
  receive; FENTRY observes final release starting, not `close(2)` success.
  Tracing needs kernel BTF, trampolines, typed socket-cookie support and
  the function argument count helper for FEXIT. `UDP_POLICY` enables the
  stream and, separately, successful operation byte counts. Without
  `ACCOUNTING`, `DNS_LENGTHS` measures only sends to UDP port 53, never
  receives or traffic to another port. `UDP_EVENTS`
  (256 KiB) carries 96-byte `UDP_ABI` records, including socket namespace
  and cookie. No packet counts, payload, ancillary data or pointer values.
  A measured zero is explicit. `peer` tells where the remote endpoint came
  from. `PEER_MESSAGE` was supplied or returned with the message. A zero
  family is interpreted only on a successful IPv4 send with a complete
  sockaddr_in, nonzero address and port. Only kernel address fields are
  probe-read; no name pointer is kept or used after the hook. Without a
  message address, `PEER_CONNECTED` is the socket's destination on return,
  only in state `TCP_ESTABLISHED` (how UDP marks connect(2)) with a nonzero
  port and address. Disconnect clears the state, port and IPv4 address but
  leaves the old IPv6 address, which is therefore never read alone. IPv6
  sockets hold an IPv4 destination in mapped form; only a link-local one has
  a scope, from the bound interface. The connected source is weaker: another
  thread can reconnect or disconnect during the call, a datagram queued
  before connect(2) can come from elsewhere, and a corked send keeps an
  earlier destination. Otherwise there is no peer. An `AF_INET6` send with a
  16-byte address also has none: kernels before 6.3 without the stable fix
  leave `msg_name` of an IPv4-mapped send in a dead stack frame that looks
  the same. No coverage claims for routing, forwarding, tunnel interfaces,
  offload or delivery. `UDP_COUNTS` separates output losses, unreadable
  fields, excluded workers and excluded transfers (including peeks and
  truncated reads). Neither optional stream measures kernel-skipped runs.
- `src/raw.rs` and `src/raw_sensor.rs`: optional FEXIT pair. `raw_open`
  reports a successful `__sys_socket` for IPv4/IPv6 `SOCK_RAW` or
  `AF_PACKET` raw or cooked sockets, including legacy `SOCK_PACKET` with
  `AF_INET` or `AF_PACKET` (both reported as packet sockets). Packet
  EtherTypes use the low 16 bits converted to host order. Only the observed caller's
  tgid and group-leader start time are used. Excludes the agent, kernel and
  I/O workers; does not cover alternative paths such as io_uring socket
  creation or existing sockets. `raw_promisc` reports successful
  `__dev_set_promiscuity` zero crossings confirmed by the resulting device
  flags. A reference can be released asynchronously, so it names only the
  interface and state, never an actor. `RAW_POLICY` sets host network
  namespace (zero disables) and agent tgid. `RAW_EVENTS` (64 KiB) carries
  48-byte `RAW_ABI` records. `RAW_COUNTS` separates ring failures and
  unreadable evidence. Neither hook captures packets or sets device flags.
  Both need traceable functions and the FEXIT argument count helper.
- `shim/exec_record.c`: its CO-RE C shim, one read function per path
  (start, parent, `real_cred` ids and capabilities, exe inode, argument
  range, session, terminal, descriptor table, open file, socket family),
  plus the fork and exit reads (`am_fork_ids`, `am_exit_live`,
  `am_exit_status`, `am_exit_leader`) and the connect reads.
- `shim/exec_task.c`: the CO-RE C shim. Reads
  `task->group_leader->start_boottime` and `task->real_parent->tgid`
  with `BPF_CORE_READ_INTO`.

The production hooks use plain atomic BPF adds for counters, reserving the
high half for exhaustion. `TCP_BUSY` uses odd keys for exclusive access to
per-CPU serial and sample slots, separate from aligned socket keys. A nested
allocation is refused rather than reusing a serial, and the sequence stops
before the reserved high bit. The [arm64 JIT at the 5.14 support floor](https://raw.githubusercontent.com/torvalds/linux/v5.14/arch/arm64/net/bpf_jit_comp.c)
accepts only non-fetching adds for atomic operations. Even disabled branches
are compiled, so the object check rejects newer atomics in all executable
sections. The loader checks actual hook availability on each distribution.

Host builds (`cargo build --workspace`) compile only the library and the
stub; `aya-ebpf` is a dependency for `target_arch = "bpf"` only.

## Building the BPF object

`sh scripts/ebpf-build.sh` builds both objects (`exec-spike` and
`exec-sensor`), or only the one named (`sh scripts/ebpf-build.sh
exec-sensor`); for each it generates `vmlinux.h` from kernel BTF, compiles
its shim to LLVM bitcode, links it into the Rust program with
`bpf-linker --btf`, writes `llvm-objdump -dr` output and fails when the
object lacks a required CO-RE record or contains a local build path
(debug info paths are remapped). For `exec-sensor` it also runs
`sh scripts/ebpf-object-check.sh <object>`, which fails unless the object is
a BPF ELF with the programs, sections, maps and map types the loader
(`crates/sensor-linux/src/exec/sensor.rs`) takes, the `Dual MIT/GPL`
license, `.BTF` and CO-RE relocation records in `.BTF.ext`; it reads the
file with GNU `readelf` and `od` and loads nothing. `CARGO_TARGET_DIR` must be outside
the repository; the default is the per-worktree directory of AGENTS.md
section 10; it is resolved (`.`, `..`, symlinks) before anything is created.

Check a saved listing without building or loading anything:

- `sh scripts/ebpf-build.sh --check-listing <listing>`: spike reads
  (`group_leader`, `start_boottime`, `real_parent`, `tgid`) in
  `sched_process_exec` in section `tracepoint`.
- `sh scripts/ebpf-build.sh --check-sensor-listing <listing>`:
  `SENSOR_FIELDS` in `sched_process_exec`, `FORK_FIELDS` in
  `sched_process_fork`, `EXIT_FIELDS` in `sched_process_exit` and
  `CONNECT_FIELDS` in `inet_sock_set_state`, plus the TCP fields for
  `tcp_state`, `tcp_listen_ok`, `tcp_accept_ok`, `tcp_sent` and `tcp_received`,
  and the UDP socket, caller and message fields applicable to each hook.
  Each read must appear in its own program and section. The check requires
  inlined reads: an out-of-line shim alone does not prove who calls it.
  `sh scripts/tests/ebpf-build-test.sh` tests that boundary.

Build requirements (none at runtime):

- `nightly-2026-11-01` (rustc 1.101.0-nightly f9ceb4a4d, LLVM 23.1.4) with
  the `rust-src` component (`rustup toolchain install nightly-2026-11-01
  --profile minimal --component rust-src`): `-Z build-std=core` needs
  nightly. `EBPF_TOOLCHAIN` overrides it. The workspace toolchain in
  `rust-toolchain.toml` stays stable and is not used for this build.
- `bpf-linker` 0.13.0 on `PATH` (LLVM 23.1.4, the nightly's LLVM): the
  official release asset `bpf-linker-x86_64-unknown-linux-musl.tar.zst`,
  SHA-256 `0e9b2b30f68898177f1cb6f0ecbfa909a82479473a49a0ef66529fd088e3e410`
  ([release v0.13.0](https://github.com/aya-rs/bpf-linker/releases/tag/v0.13.0);
  its notes list nightly-2026-11-01 as the last toolchain tested).
  The LLVM major versions of the nightly and bpf-linker must match
  ([bpf-linker BUILDING.md](https://github.com/aya-rs/bpf-linker/blob/main/BUILDING.md)).
- clang with the BPF target; its bitcode must be readable by bpf-linker's
  LLVM (same or older major version). Built with clang 21.1.8.
- `llvm-objdump` from LLVM 18 or later (21.1.8 used).
- `bpftool` (v7.7.0 with libbpf 1.7 used) and a BTF file
  (`/sys/kernel/btf/vmlinux` by default). `ebpf-shim/tools.txt` records the
  versions and the SHA-256 of the BTF file used.
- libbpf headers `bpf/bpf_helpers.h` and `bpf/bpf_core_read.h`, directory in
  `LIBBPF_INCLUDE`.

Method: [aya book, Rust with C shims](https://aya-rs.dev/book/aya/co-re/rust-with-c-shims).

In the linked `exec-spike` object the shim is inlined into `sched_process_exec` (no
`am_read_exec_task` symbol; the CO-RE records sit in that program). The
only other functions are the `memcpy`, `memmove`, `memset`, `memcmp` and
`bcmp` that bpf-linker exports, with global BTF linkage;
`sched_process_exec` calls `memset` three times as a BPF-to-BPF call.
The verifier accepted them on Rocky 9 (kernel 5.14.0-741.22.1.el9_9) in
the P1.1.1 VM run (`tests/integration/README.md`, exec-spike.sh).

The production `exec-sensor` object contains the exec, fork, exit, TCP/UDP
and raw network programs. A build check does not verify runtime attachment.
The CI `ebpf` job and the release workflow build it with the same tools
and both checks above (P0.2.11).

For the historical object and cross-kernel relocation check, see the
[spike harness](../../tests/integration/README.md#exec-spikesh).
Design: docs/architecture/LINUX-SENSORS.md, docs/decisions/0002-linux-telemetry-ebpf-aya-fanotify.md, docs/decisions/0010-ebpf-core-c-shims.md
