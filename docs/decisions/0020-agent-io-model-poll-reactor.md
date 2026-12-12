# 0020. Agent I/O model: one poll-based thread for the control socket, no async runtime

- Status: Accepted
- Date: 2026-12-12
- Task: P1.4.4

## Context

OVERVIEW.md's draft planned "a tokio runtime" for the agent's I/O: the
control socket, outputs, timers and update checks. P1.4.2 built the
pipeline on plain OS threads, a mutex and condition variables, and left the
runtime choice to the first task that needs I/O: the control socket
(P1.4.4).

Forces:

- The agent is a root daemon. Every crate it links is attack surface and
  audit work (THREAT-MODEL.md); the socket is its one local surface for
  unprivileged users.
- Clients are few: `ctl` invocations, one session helper per logged-in
  user (P6.7.6), one desktop app (P10). Single digits, tens at most.
- Hard requirements: bounded memory per client, timeouts on idle and
  half-written requests, no client can block the pipeline (ADR-0016),
  shutdown within the existing 5 s deadline (`SHUTDOWN_DEADLINE`), and
  near-zero idle CPU: no busy polling (PLAN.md section 8: under 1% of a
  core when idle).
- Later I/O named in the docs: webhook and email outputs with TLS (P5.2.x,
  P6.7.5), timers, signed update fetches (P6.7.3). None exists yet.

Dependency counts were taken with `cargo tree -e normal` on 2026-12-12.
The agent today links 25 crates besides itself (serde, toml, rustix,
signal-hook and their dependencies).

## Decision

Option (b): one control thread runs a `poll(2)` loop over the listening
socket, every client socket (non-blocking) and an `eventfd` for wake-ups.
No async runtime.

- It adds no crate: `rustix` (already linked) gains its `net` feature
  (peer credentials) and `event` feature (`poll`, `eventfd`); sockets are
  std's `UnixListener` and `UnixStream`.
- The thread sleeps in `poll` with a timeout equal to the nearest client
  deadline (read, idle, write, slow subscriber), or none: an agent with a
  `ctl events tail` attached and no events uses no CPU.
- Each client is a small state machine: a `LineSplitter` bounded by
  `REQUEST_LINE_MAX_BYTES`, an outgoing buffer with a byte limit, and
  deadlines. No client can hold a thread, because no thread waits on a
  client; requests today are served from memory in microseconds.
- The pipeline's consumer thread feeds subscribers through a non-blocking
  tap (`stage::Consumer`): it appends to a per-subscriber bounded buffer
  under a short lock and writes the `eventfd` only when a buffer goes from
  empty to non-empty.
- Shutdown writes the `eventfd`; the thread sends `end` to subscribers
  within the deadline, closes every socket and removes the socket file.

The control socket's rules (limits, timeouts, roles) are in OVERVIEW.md
("Local IPC") and the agent's `control` module docs.

### What makes us revisit it

- A request that cannot be served from memory in well under a millisecond
  (store queries for `alerts.list`, P1.6.1; scans, P3.3.2): serve it on a
  worker thread that hands the result back through the same `eventfd`,
  or revisit this decision if that becomes the common case.
- Many concurrent connections (hundreds): move from `poll` to `epoll`,
  which `rustix` also has, without a new crate.
- Outputs that need many concurrent network connections with TLS and
  retries (webhooks, email): each output can run on its own thread with a
  blocking client and bounded queue first; a task that shows this does not
  meet the budgets writes a new ADR for a runtime then, with its own
  `cargo tree` count.

## Alternatives considered

- **(a) Blocking std sockets with a small, bounded number of client
  threads.** No new crate either (`SO_RCVTIMEO` and `SO_SNDTIMEO` through
  std, peer credentials through `rustix`). It loses on the details: a
  subscriber thread blocked on its condition variable does not notice that
  its client closed the connection, so each subscription needs a second
  thread reading for end-of-file, or a periodic wake-up (polling); a clean
  shutdown must track every client descriptor to `shutdown(2)` it and wake
  the blocked `accept`; and each limit (threads, timeouts, buffers) is
  spread over many threads. It would work, but (b) is the same amount of
  code with one thread, one place for every deadline and no thread a
  client can hold.
- **(c) tokio.** The minimal set for this use (`rt`, `net`, `time`,
  `sync`, `io-util`, no default features) adds 5 crates: `tokio` (MIT,
  108 793 lines of Rust), `mio` (MIT, 13 611), `socket2` (MIT OR
  Apache-2.0, 8 515), `bytes` (MIT, 10 007) and `pin-project-lite`
  (Apache-2.0 OR MIT, 1 846): about 143 000 lines, more than the whole
  agent and common crates together. With `macros` and `signal`,
  `tokio-macros` (MIT) as well. All licences are on the ADR-0009
  allowlist, so licensing does not decide it. It meets the requirements
  (timeouts and cancellation are convenient), but for a handful of local
  clients it adds the largest dependency of the agent, a second
  concurrency model next to the pipeline's threads, and a bridge for the
  synchronous consumer boundary, without a requirement that needs it.

## Consequences

- No new dependency; `rustix` gains the features `net` and `event` in the
  agent. `ctl` is a plain blocking client on std's `UnixStream`: one
  connection, socket timeouts.
- OVERVIEW.md's process and thread model drops the tokio runtime and
  names the `control` thread.
- P1.6.1 (alerts through the socket) decides whether store reads run on
  the control thread or a worker; P1.4.7 (client independence) keeps the
  slow-subscriber policy in this thread; P5.2.x (outputs) starts from
  blocking clients on their own threads and needs an ADR to add a runtime.
