# VM test runners for the kernel matrix

- Date: 2026-12-12
- Task: P0.2.7
- Status: complete

## Question

Privileged tests (root, eBPF, fanotify permission events, enforcement) run
only in disposable VMs on the ADR-0011 matrix: Rocky Linux 9, Ubuntu 22.04
and 24.04, Debian 12 and 13, current Fedora. P1.1.2 and P6.4.2 must test the
distribution kernels as shipped, with their backports (RHEL 9's 5.14 is the
point), not a mainline build. Which runner should automate the manual guide
in `tests/README.md`: vmtest, virtme-ng, little-vm-helper, or a small POSIX
sh wrapper around plain QEMU and cloud-init?

Needs, from the task brief:

- (a) boots unmodified vendor cloud images of the six entries;
- (b) runs without root on the host and in GitHub-hosted CI runners;
- (c) runs a command as root in the guest and returns its exit status and
  output, with a timeout;
- (d) gets artifacts in without a read-write host directory in the guest
  (`tests/README.md` safety rules);
- (e) licence (ADR-0009), maintenance, dependencies it drags in;
- (f) aarch64;
- (g) how much of the manual guide it replaces versus duplicates.

All pages were read on 2026-12-12. Hands-on runs used an x86_64 Linux
workstation with QEMU 10.2.1, KVM through `/dev/kvm` (user ACL, no root, no
`kvm` group) and tools installed only into a throwaway cache directory.

## Summary

- None of the three tools boots a vendor cloud image with its own kernel
  and then runs a command as root without extra guest setup: vmtest's image
  mode needs `qemu-guest-agent` and a read-write 9p share of the host
  directory; virtme-ng and little-vm-helper boot a kernel of their choice
  (or a purpose-built image) rather than a cloud image with cloud-init.
- Hands-on: vmtest 0.18.0 failed on both images tried (Fedora 45: the guest
  agent could not create its mount point; Rocky 9: no guest agent
  connection within its timeout). virtme-ng 1.42 ran `uname -r` rootless in
  3 s, but in a mainline 6.6 kernel on the host's own root filesystem.
  little-vm-helper was evaluated from its source and documentation (needs Go
  or Docker; neither available without root here).
- A POSIX sh wrapper around QEMU, cloud-init and SSH (`scripts/vm-test.sh`)
  meets (a) to (d) with no new dependency. It booted all six matrix images
  with KVM and default BIOS firmware, ran the in-VM checks, propagated exit
  statuses, enforced timeouts and cleaned up after success, failure and
  SIGTERM.
- GitHub-hosted Linux runners provide KVM; the runner user gets access to
  `/dev/kvm` through a udev rule that GitHub documents. QEMU is not in the
  ubuntu-24.04 runner image and must be installed with apt.
- Recommendation (ADR-0019): the sh wrapper. It is the smallest option that
  fully meets (a) to (d).

## Findings

### vmtest

- "enables you to quickly and programmatically run tests inside a virtual
  machine"; two modes: a `kernel` target that boots a given kernel on the
  host's root filesystem (or a rootfs directory) over 9p, and an `image`
  target that boots a disk image. Licence Apache-2.0 (GitHub API), written
  in Rust, latest release v0.18.0 of 2025-01-10, last push 2026-04-22.
  Static binaries for x86_64, aarch64 and s390x are release assets, with no
  published checksums. Source: https://github.com/danobi/vmtest and
  https://api.github.com/repos/danobi/vmtest/releases
- Image mode: the image needs `qemu-guest-agent`; the host needs QEMU,
  `qemu-guest-agent` and OVMF. In image mode `/mnt/vmtest` "contains the
  full directory tree of the host machine rooted at the directory containing
  `vmtest.toml`. This directory tree is shared - not copied - with both
  readable and writable permissions." Source:
  https://raw.githubusercontent.com/danobi/vmtest/master/README.md
- Config: `uefi` defaults to false (BIOS); extra mounts default to
  read-only, but the `/mnt/vmtest` share in image mode is read-write; the
  command runs in `bash`; `num_cpus`, `memory`, `extra_args`. No command
  timeout option is documented. Source:
  https://raw.githubusercontent.com/danobi/vmtest/master/docs/config.md
- Hands-on: `cargo install --locked vmtest` (v0.18.0) into the tool
  directory built in 28 s. With a qcow2 overlay of the verified Fedora 45
  Generic image as `image`, Fedora booted in about 9 s and the guest agent
  connected, but the run failed: "mkdir: cannot create directory
  '/mnt/vmtest': Permission denied ... Failed to mount shared directory in
  guest" (exit 69). With the Rocky 9 GenericCloud image: "Failed to connect
  QGA ... Timed out waiting for QGA connection" (exit 69). The cause was not
  investigated further (our reading: the guest agent is confined or not
  started in these images). The Ubuntu 22.04 and 24.04 image manifests do
  not list `qemu-guest-agent`
  (https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.manifest,
  https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.manifest),
  so image mode would need modified images there.
- Against our needs: (a) no for unmodified images; (b) yes; (c) yes, through
  the guest agent; (d) no, the host share is read-write in image mode;
  (e) Apache-2.0, a Rust build or an unchecksummed binary, last release
  almost two years old; (f) aarch64 binary published; (g) replaces the boot
  and run steps, but not image download and verification.

### virtme-ng

- Builds and runs kernels "in a virtualized environment that is an exact
  copy-on-write copy of your live system". `vng -r <kernel>` runs an
  installed, downloaded or built kernel on the host's root filesystem;
  `--root-disk` boots a disk image as root, but "The kernel under test still
  comes from the host, and so do its modules and the virtme-ng guest tools";
  systemd as init is optional (`--systemd`). Source:
  https://raw.githubusercontent.com/arighi/virtme-ng/main/README.md
- Licence GPL-2.0-only (PyPI metadata), Python 3.10 or later, depends on
  `argcomplete` and `requests`; release 1.42 on 2026-10-13, last push
  2026-12-11. Source: https://pypi.org/pypi/virtme-ng/json and
  https://api.github.com/repos/arighi/virtme-ng
- Its README says KVM works on GitHub's standard Linux runners but "has to
  be manually enabled" (links to the GitHub changelog cited below).
- Hands-on: `pip install virtme-ng==1.42` into a venv in the tool directory;
  `vng -r v6.6 -- uname -r` downloaded an Ubuntu mainline 6.6 build and
  printed `6.6.0-060600-generic` in 3 s, without root. Running the host's
  own kernel failed for an unprivileged user because the distribution
  kernel image under `/boot` is mode 0600 (our host).
- Against our needs: (a) no: the guest is the host's userspace with a chosen
  kernel, not the vendor image booted through its own boot loader, initramfs
  and systemd; testing Rocky's kernel would mean extracting it and its
  modules from the image; (b) yes; (c) yes, fast; (d) the host filesystem is
  shared copy-on-write, so the host tree is visible to root in the guest;
  (e) GPL-2.0-only, fine as a separate tool we do not redistribute, but
  outside the ADR-0009 allowlist for anything we would ship; Python;
  (f) foreign architectures supported with a matching kernel; (g) replaces
  little of the guide; it answers a different question (kernel development).

### little-vm-helper (lvh)

- "a VM management tool, aimed for testing and development of features that
  depend on the kernel, such as BPF", used by Cilium, Tetragon and pwru. It
  builds root images with mmdebstrap and libguestfs (Debian sid, hardcoded),
  builds or downloads kernels (a catalog of mainline lines plus `rhel8`), and
  boots images with QEMU; images and kernels are also published as OCI
  images on quay.io. Only amd64 images carry a boot loader; arm64 needs an
  external `--kernel`. Source:
  https://raw.githubusercontent.com/cilium/little-vm-helper/main/README.md
- `lvh run` is "a convenience wrapper around qemu": it boots the image file
  in place (no overlay), forwards ports as `hostfwd=tcp::<port>-:<port>`
  (all host addresses, not only 127.0.0.1), mounts `--host-mount` with 9p
  `security_model=none`, and does not run a command or wait for it; the
  GitHub action runs commands over SSH as root in the lvh images and
  requires a `host-mount` input. Sources:
  https://raw.githubusercontent.com/cilium/little-vm-helper/main/cmd/lvh/runner/runner.go,
  https://raw.githubusercontent.com/cilium/little-vm-helper/main/pkg/runner/qemu.go,
  https://raw.githubusercontent.com/cilium/little-vm-helper/main/pkg/runner/portforward.go,
  https://raw.githubusercontent.com/cilium/little-vm-helper/main/action.yaml
- Licence Apache-2.0, Go, release v0.0.35 on 2026-12-01 with no binary
  assets (GitHub API); the action uses a Docker image of the CLI. Source:
  https://api.github.com/repos/cilium/little-vm-helper/releases
- Not tried hands-on: it needs a Go toolchain or Docker; neither is
  installed, and the image build needs libguestfs and mmdebstrap. Evaluated
  from documentation and source only.
- Against our needs: (a) not for vendor cloud images with their kernels;
  its images are Debian-based with lvh-built kernels; (b) running yes,
  image building may need root; (c) not by itself; (d) its documented
  workflow shares a host directory read-write; (e) Apache-2.0, Go or Docker;
  (f) arm64 with an external kernel; (g) duplicates the QEMU start only.

### Plain QEMU, cloud-init and SSH in a POSIX sh script

- The manual guide already describes and partly validated this procedure
  ([test-vm-images](2026-12-12-test-vm-images.md)): pristine image,
  checksum and signature, qcow2 overlay, per-run key, NoCloud seed with
  xorriso, user-mode networking with SSH on 127.0.0.1, scp, destroy.
- `scripts/vm-test.sh` automates exactly that: one table of image URL,
  checksum file, algorithm, signature and pinned key fingerprint; the
  checksum is verified on every run against the checksum file fetched in the
  same run; the signature is checked with `gpgv` and the VALIDSIG
  fingerprint must equal the pinned one; overlay per run; random free port
  with a retry if QEMU cannot bind; serial console to a file; command as
  root through `sudo` over SSH with a host-side timeout; cleanup in an EXIT
  trap that kills QEMU only by the pid in its pidfile and only if that
  process's command line names the run directory.
- Dependencies: QEMU, qemu-img, OpenSSH client, curl, gpg and gpgv,
  coreutils, util-linux `flock`, and xorriso (or genisoimage or
  cloud-localds). All are distribution packages and already needed by the
  manual guide; no new language or crate.
- Against our needs: (a) yes, all six booted (below); (b) yes, no root; on
  GitHub with the documented udev rule; (c) yes; (d) yes, scp only, nothing
  shared; (e) our own code, MIT OR Apache-2.0; (f) not implemented: the
  aarch64 path (UEFI firmware, `qemu-system-aarch64 -machine virt`) is
  documented in the guide and stays a follow-up; (g) replaces the guide's
  procedure; the guide stays as the reference and fallback.

### GitHub-hosted runners and KVM

- GitHub documentation: "GitHub-hosted Linux runners support hardware
  acceleration for Android SDK tools"; standard runners for public
  repositories, `ubuntu-24.04` included, have 4 CPUs, 16 GB RAM and 14 GB
  SSD. Source:
  https://docs.github.com/en/actions/reference/runners/github-hosted-runners
- GitHub changelog 2024-04-02: hardware acceleration is available on the
  2-vCPU and larger Linux runners; "Actions users will need to add the
  runner user to the KVM user group" with a udev rule
  (`KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"`,
  then `udevadm control --reload-rules` and
  `udevadm trigger --name-match=kvm`). Source:
  https://github.blog/changelog/2024-04-02-github-actions-hardware-accelerated-android-virtualization-now-available/
- The ubuntu-24.04 runner image lists no QEMU package (image version
  20261129.29.1); the CI job installs `qemu-system-x86`, `qemu-utils` and
  `xorriso` with apt. Source:
  https://raw.githubusercontent.com/actions/runner-images/main/images/ubuntu/Ubuntu2404-Readme.md
- Not verified: no workflow ran, because the repository is not published
  yet. Whether the cloud images boot within the job timeout on a 4-vCPU
  runner, and the download time from the vendor hosts, are unknown.

### Real runs of `scripts/vm-test.sh`

Host as above, KVM, defaults (2 vCPUs, 4 GiB, BIOS firmware, q35). Cache
paths are shown as `<cache>`. First run of each entry downloaded its image;
later runs re-verified the cached image against a freshly fetched checksum
file. Durations from the summary lines include the image check.

| Entry | Kernel | OS | Signature | Duration |
| --- | --- | --- | --- | --- |
| rocky9 | 5.14.0-741.22.1.el9_9.x86_64 | Rocky Linux 9.9 (Blue Onyx) | good, `21CB…275D` | 16 s |
| ubuntu2204 | 5.15.0-203-generic | Ubuntu 22.04.5 LTS | good, `D2EB…7C81` | 32 s with download |
| ubuntu2404 | 6.8.0-147-generic | Ubuntu 24.04.5 LTS | good, `D2EB…7C81` | 26 s with download |
| debian12 | 6.1.0-58-cloud-amd64 | Debian GNU/Linux 12 (bookworm) | none (HTTPS only) | 20 s with download |
| debian13 | 6.12.121+deb13-cloud-amd64 | Debian GNU/Linux 13 (trixie) | none (HTTPS only) | 22 s with download |
| fedora | 7.2.11-300.fc45.x86_64 | Fedora Linux 45 (Cloud Edition) | good, `4F50…861E` | 16 s |

Images verified (checksums as listed by the vendor today):

- rocky9 `Rocky-9-GenericCloud-Base.latest.x86_64.qcow2` sha256
  `4f88f4209de50813d8054ab97309e7169a580206a0c4ea04f375d36c4846d50e`
  (the same file as `Rocky-9-GenericCloud-Base-9.9-20261112.0.x86_64.qcow2`)
- ubuntu2204 `jammy-server-cloudimg-amd64.img` sha256
  `77d19e53656f87c95f1f6c6be59c789083b3f77fa08f9d88011ee04085c61f87`
- ubuntu2404 `noble-server-cloudimg-amd64.img` sha256
  `04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94`
- debian12 `debian-12-genericcloud-amd64.qcow2` sha512
  `b2d62a18c4b9101f7c554b23488933d8bd7dffcfc5c0da3126b541601381bab4cd63fd12c75b25dd1cd3fbbcc43a98f796815daedd8f0e73c96e504c047292ab`
- debian13 `debian-13-genericcloud-amd64.qcow2` sha512
  `5edd7292735159fc16780bd3a4316e35a3efd1cfd0bf4f8696ebb59142c764d793a4b274bbae704c7cf63b8de8dc8bff03ac8ec2c4f6e1d5e7bd0d13607afb9b`
- fedora `Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2` sha256
  `50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0`

In-VM checks (`--check`), one line per entry:

| Entry | BTF | cgroup | fanotify (both options) | LSM list | Lockdown | systemd |
| --- | --- | --- | --- | --- | --- | --- |
| rocky9 | present | cgroup2fs | =y | `lockdown,capability,landlock,yama,selinux,bpf` | `[none]` | 252 |
| ubuntu2204 | present | cgroup2fs | =y | `lockdown,capability,landlock,yama,apparmor` | `[none]` | 249 |
| ubuntu2404 | present | cgroup2fs | =y | `lockdown,capability,landlock,yama,apparmor` | `[none]` | 255 |
| debian12 | present | cgroup2fs | =y | `lockdown,capability,landlock,yama,apparmor,tomoyo,bpf` | `[none]` | 252 |
| debian13 | present | cgroup2fs | =y | `lockdown,capability,landlock,yama,apparmor,tomoyo,bpf,ipe,ima,evm` | `[none]` | 257 |
| fedora | present | cgroup2fs | =y | `lockdown,capability,yama,selinux,bpf,landlock,ipe,ima,evm` | `[none]` | 262 |

The checks match the guide's expectations on every entry: BTF, cgroup v2,
fanotify permission events, no lockdown, and `bpf` active everywhere except
Ubuntu. The kernel config was read from `/boot/config-<release>` on all six.

Rocky 9 and Fedora, each case run once per entry (both entries in parallel,
which also exercised parallel port selection):

```sh
sh scripts/vm-test.sh --cache <cache> --check rocky9 -- uname -r
# checks as above, then: 5.14.0-741.22.1.el9_9.x86_64, exit 0
sh scripts/vm-test.sh --cache <cache> rocky9 -- sh -c 'echo to-stderr >&2; exit 3'
# to-stderr on stderr; result=exit:3; exit 3
sh scripts/vm-test.sh --cache <cache> --timeout 5 rocky9 -- sleep 60
# vm-test: command timed out after 5s; result=command-timeout; exit 92
sh scripts/vm-test.sh --cache <cache> rocky9 <artifacts>/tool.sh -- sh -c 'ls -l tool.sh && ./tool.sh'
# -rwxr-xr-x. 1 tester tester 54 ... tool.sh
# artifact ok: uid=0 cwd=<tester's home>/artifacts; exit 0
```

The same on `fedora` gave the same results (exit 0, 3, 92, 0; artifact
mode 0755, uid 0). A SIGTERM to the runner 8 s after start (during boot)
gave exit 143. A `--keep` run left the VM up; the printed `ssh` command
connected and printed the kernel release; the printed clean-up command
stopped the QEMU pid. After all runs no `run.*` directory was left in the
cache and `pgrep -a qemu-system` listed nothing.

Facts that differ from the manual guide: none of the images needed UEFI;
default BIOS firmware booted all six. cloud-init accepted the guide's
user-data on all six (user `tester`, key login, passwordless sudo). The
`ubuntu` and `fedora` default users are not created, because the seed
lists only `tester`.

## Implications

- ADR-0019: use the sh wrapper `scripts/vm-test.sh`; no third-party runner.
- P1.1.2 runs `sh scripts/vm-test.sh rocky9 <object> <loader> -- ...` and the
  same on `fedora`; P6.4.2 runs the packaged agent on all six entries.
- CI job `vm` installs QEMU, opens `/dev/kvm` with GitHub's udev rule, and
  boots Rocky 9 and Fedora. Unverified until the repository is published.
- Debian checksum files stay unsigned; `--pin` and a dated image URL give
  reproducible runs where it matters.

## Follow-up

- aarch64 support in the runner (UEFI firmware, `qemu-system-aarch64`):
  needs an aarch64 host or slow TCG emulation.
- Replace the Fedora row when Fedora 46 ships (with the P0.2.4 note).
- First CI run after publication (P0.1.10): record boot times on a 4-vCPU
  runner and whether downloads from the vendor hosts are reliable enough;
  add an image cache keyed by the image checksum only if they are not.
