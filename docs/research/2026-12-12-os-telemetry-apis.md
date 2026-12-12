# OS telemetry and enforcement APIs

- Date: 2026-12-12
- Task: P0.1.1
- Status: planning-level survey. Verify version details in P1.1.2 and P1.4.3.

## Question

Which kernel and OS mechanisms let a userspace agent observe and block
process, file and network activity on Linux, macOS and Windows?

## Linux

### eBPF

- Hook types: tracepoints (stable ABI), kprobes and fentry (kernel
  internals, need CO-RE), LSM hooks (BPF LSM), cgroup socket and skb hooks,
  traffic control and XDP (packets), uprobes (userspace functions).
- Event transport: BPF ring buffer (kernel 5.8+); perf buffer before that.
- CO-RE (compile once, run everywhere) adapts programs to each kernel's type
  layout at load time using the kernel's BTF.
- Enforcement: send a signal from eBPF, override a return value (only for
  functions that allow error injection), or return an error from a BPF LSM hook.
- Licensing: kernel-side programs must declare a GPL-compatible license to use
  GPL-only helpers. Elastic keeps kernel code in a separate `GPL/` tree.
- Prior art kernel floors: Elastic Defend eBPF events need 5.11+, tracefs on
  older kernels; Kunai reports 5.4 to 6.6 LTS.
- Sources: https://github.com/elastic/ebpf/blob/main/docs/events.md ,
  https://github.com/elastic/ebpf , https://tetragon.io/docs/concepts/enforcement/ ,
  https://isc.sans.edu/diary/31054

### Rust eBPF tooling

- aya: write both userspace and eBPF programs in Rust; CO-RE support
  documented; growing adoption; work in progress (FOSDEM 2026) to promote
  Rust's eBPF targets to Tier 2. Current builds of the eBPF side use a
  nightly toolchain and `bpf-linker` (verify in P1.1.1).
- libbpf (C) remains the reference CO-RE implementation; `libbpf-rs` wraps it
  for Rust userspace. Third-party comparisons rate libbpf slightly ahead on
  maturity.
- Sources: https://github.com/aya-rs/aya , https://aya-rs.dev/book/aya/co-re/support ,
  https://aya-rs.dev/book/aya/co-re.html ,
  https://archive.fosdem.org/2026/schedule/event/T7LDUJ-aya/ ,
  https://faun.dev/toolbox/aya-vs-libbpf/ (secondary) ,
  https://blog.mickeyzzc.top/en/posts/telemetry/ebpf-zig-lang-dev/ (secondary)

### BPF LSM availability

- Many distro kernels are built with `CONFIG_BPF_LSM=y` but do not list `bpf`
  in the active LSMs; enabling it needs the `lsm=` boot parameter. Example: an
  Ubuntu 6.17 Azure kernel with `CONFIG_LSM="landlock,lockdown,yama,integrity,apparmor"`.
- Conclusion: BPF LSM is an optional backend, never a requirement.
- Sources: https://github.com/actions/runner-images/issues/14783 ,
  https://github.com/lockc-project/lockc/issues/159 ,
  https://askubuntu.com/questions/1551403/enable-bpf-lsm-on-ubuntu-24-04-azure

### fanotify

- Notification events: create, modify, close-write, move, delete, attribute
  changes (with FID reporting modes).
- Permission events block the caller until the listener answers:
  `FAN_OPEN_PERM`, `FAN_ACCESS_PERM`, `FAN_OPEN_EXEC_PERM` (since 5.0),
  `FAN_PRE_ACCESS` (since 6.14). Needs `CONFIG_FANOTIFY_ACCESS_PERMISSIONS`.
- Used by ClamAV on-access scanning. Risk: a slow or hung listener stalls
  file access system-wide; needs timeouts and fail-open handling.
- Sources: https://www.man7.org/linux/man-pages/man2/fanotify_mark.2.html ,
  https://docs.clamav.net/manual/OnAccess.html

### Other Linux sources (well-known, no external source needed)

- inotify: change notifications without the acting pid; per-user watch limits.
- Netlink proc connector: exec, fork, exit notifications without arguments.
- Netlink sock_diag: socket snapshots.
- Audit subsystem: rich syscall records; one unicast consumer (normally
  auditd); overhead at high rates.
- procfs and sysfs: process, module and mount state for snapshots and
  cross-view checks.
- nftables: packet filtering for IP blocks and host isolation.

### TLS plaintext (optional, later)

- eCapture reads TLS plaintext with uprobes on OpenSSL, BoringSSL, GnuTLS and
  Go TLS, without a MITM proxy. Requires root. Privacy-sensitive: opt-in only.
- Source: https://github.com/gojue/ecapture

## macOS (P9)

- Endpoint Security framework: userland API to receive system events
  (process exec, fork, mounts, signals and more) and allow or deny them.
  Replaces kernel extensions. Runs as a system extension; requires the
  `com.apple.developer.endpoint-security.client` entitlement from Apple.
- Network Extension framework for network flows and filtering.
- Microsoft Defender for Endpoint on macOS uses Endpoint Security and network
  system extensions.
- Sources: https://developer.apple.com/documentation/endpointsecurity ,
  https://developer.apple.com/documentation/endpointsecurity/monitoring-system-events-with-endpoint-security ,
  https://www.elastic.co/blog/mac-system-extensions-for-threat-detection-part-3 ,
  https://learn.microsoft.com/en-us/defender-endpoint/mac-support-sys-ext

## Windows (P8)

- Early Launch Anti-Malware (ELAM) drivers must be specially signed by
  Microsoft after passing certification tests (WHQL).
- File and network visibility at kernel level needs drivers (file system
  minifilter, Windows Filtering Platform), which need Microsoft signing.
  User-mode ETW is the practical first step.
- Sources: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/elam-prerequisites ,
  https://learn.microsoft.com/en-us/windows/win32/w8cookbook/secured-boot

## Implications

- Linux: eBPF (tracepoints first) plus fanotify covers visibility and
  blocking without kernel modules. Plan for kernels without BPF LSM.
- Rust end to end is feasible with aya; keep a libbpf-rs fallback.
- macOS needs a Swift system extension and an Apple entitlement, so it is a
  separate track with lead time; apply early when P9 approaches.
- Windows kernel-level protection has a signing and certification cost;
  start with user-mode ETW.

## Update 2026-12-12

Platform priority confirmed by owner (Q3): Linux first, then Windows (P8),
then macOS (P9). Section phase pointers above were updated accordingly.

## Update 2026-12-12: aya CO-RE status (P0.1.8)

- The aya book's CO-RE status page (checked by its authors on 2026-10-19):
  the aya loader applies CO-RE relocations, but the Rust compiler does not yet
  emit CO-RE relocation records for ordinary Rust field accesses (pre-RFC,
  RFC #3966, issue #160616). Such accesses compile to fixed offsets and break
  when a kernel's struct layout differs.
- Documented workaround: keep kernel-struct field accesses in small C shims
  compiled by clang with `BPF_CORE_READ` and `vmlinux.h`, and keep the rest
  of the program in Rust. The alternative is C eBPF with libbpf-rs.
- Correction to "Rust eBPF tooling" above: "CO-RE support documented" covers
  the loader, not relocation emission from Rust source.
- Implications: either path needs C and clang at build time for eBPF, which
  the "Rust only" rule (AGENTS.md section 9, ADR-0001) does not allow without
  an ADR (owner question Q11). The spike (P1.1.1) must read a `task_struct`
  field whose offset differs between kernels and show CO-RE relocation records
  in the object; P1.1.2 loads that same object, unrebuilt, on the oldest and
  newest target kernels.
- Sources: https://aya-rs.dev/book/aya/co-re/support ,
  https://aya-rs.dev/book/aya/co-re/rust-with-c-shims
