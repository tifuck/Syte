# 0019. VM test runner: a POSIX sh script around QEMU and cloud-init

- Status: Accepted
- Date: 2026-12-12
- Task: P0.2.7

## Context

Everything privileged (root, eBPF, fanotify permission events, enforcement)
is tested only in disposable VMs on the ADR-0011 matrix: Rocky Linux 9,
Ubuntu 22.04 and 24.04, Debian 12 and 13, current Fedora. P1.1.2 loads one
eBPF object on the oldest and newest kernels and P6.4.2 runs the packaged
agent on all of them, so the runner must boot the vendor cloud images with
their own kernels as shipped (RHEL 9's 5.14 with backports), not a mainline
build. `tests/README.md` documents a manual procedure for this (P0.2.4).

Requirements: (a) boot unmodified vendor cloud images; (b) no root on the
host, and work on GitHub-hosted runners; (c) run a command as root in the
guest with its exit status, output and a timeout; (d) artifacts in without a
read-write host directory in the guest; (e) licence, maintenance and
dependencies; (f) aarch64; (g) how much of the manual guide it replaces.

Research: [../research/2026-12-12-vm-test-runners.md](../research/2026-12-12-vm-test-runners.md).
In short: vmtest's image mode needs a guest agent and a read-write host share
and failed on the Fedora and Rocky images; virtme-ng runs a chosen kernel on
the host's userspace; little-vm-helper boots its own Debian-based images
with its own kernels. A plain QEMU wrapper booted all six vendor images.

## Decision

- The runner is `scripts/vm-test.sh`, a POSIX sh script (dash compatible)
  around QEMU, qemu-img, cloud-init (NoCloud seed built with xorriso,
  genisoimage or cloud-localds), OpenSSH, curl, gpg and gpgv. No third-party
  runner.
- One invocation is one disposable VM and one command:
  `vm-test.sh [options] <entry> [<artifact>...] -- <command> [<arg>...]`.
  The command runs as root through `sudo` over SSH, its words passed
  unchanged; the runner exits with the command's status, or with its own
  codes for usage (2), image verification (90), boot (91), command timeout
  (92) and other runner errors (93). `--check` runs the in-VM checks of
  `tests/README.md`.
- Images: one table in the script (entry, image URL, checksum file,
  algorithm, signature kind and URL, key URL, pinned key fingerprint).
  Download once into a cache outside the repository; verify the checksum
  against a checksum file fetched in the same run on every run; verify the
  vendor signature with `gpgv` and require the pinned fingerprint where the
  vendor signs (Rocky, Ubuntu, Fedora); Debian is HTTPS only. Refuse an
  unverified image. `--pin` refuses any other checksum.
- Isolation as in the guide: qcow2 overlay per run, the base image read-only,
  per-run ed25519 key, user-mode networking with only SSH forwarded on
  127.0.0.1 to a free port per run, serial console to a file, artifacts in
  with scp, no shared host directory. Cleanup in a trap on exit and signals
  stops QEMU by its pidfile pid only and removes the run directory;
  `--keep` skips it for debugging.
- x86_64 hosts only for now. aarch64 follows the guide's documented
  commands when an aarch64 host or CI runner is needed.
- CI: job `vm` in `.github/workflows/ci.yml` runs the offline tests of the
  runner and boots Rocky 9 and Fedora with KVM on `ubuntu-24.04`, after the
  udev rule that GitHub documents for KVM access.

## Alternatives considered

- **vmtest** (Apache-2.0, Rust): image mode requires `qemu-guest-agent` in
  the guest (absent from the Ubuntu images; failed on Fedora and Rocky in our
  trial) and shares the host directory read-write at `/mnt/vmtest`, against
  the safety rules. Kernel mode boots a kernel on the host's userspace, not
  the distribution image.
- **virtme-ng** (GPL-2.0-only, Python): fast and rootless, but it boots a
  chosen kernel on a copy-on-write view of the host's filesystem; the guest
  is not the vendor distribution with its boot path, initramfs and systemd.
  Testing Rocky's kernel would mean extracting it and its modules from the
  image.
- **little-vm-helper** (Apache-2.0, Go): boots its own Debian-based images
  with kernels it builds or downloads; `run` boots the image file in place,
  forwards ports on all host addresses and documents a read-write 9p host
  mount; no command execution of its own. Needs Go or Docker, and
  libguestfs and mmdebstrap to build images.
- **Keep the manual guide only**: every test run would repeat a dozen manual
  steps and CI could not run them.

## Consequences

- No new dependency: the runner needs only the tools the manual guide
  already lists, plus `flock` (util-linux, already used by
  `scripts/progress.sh`).
- The guide in `tests/README.md` stays as the reference and fallback; the
  runner is its automation and the two change together.
- We maintain the image table: "latest" URLs move, so each run records the
  image's checksum and the guest's kernel and OS release in its summary line.
  A new Fedora release means a new table row (with the P0.2.4 note).
- Each run boots a full distribution (about 15 to 30 s with KVM per run
  here), slower than virtme-ng's kernel-only boots; acceptable for the
  matrix tests, not for tight kernel-development loops.
- Follow-ups: aarch64 support; the first CI run after publication (P0.1.10)
  checks the `vm` job on a hosted runner.
