# tests

Cross-crate tests. Unit tests live in each crate.

- [Integration](integration/README.md): privileged sensor, daemon and CLI
  checks in disposable VMs. The three [offline network verifiers](integration/README.md#network-acceptance)
  use synthetic data only; their corresponding live fixtures require isolated KVM.
- [Scenarios](scenarios/README.md): benign behavior-rule fixtures for
  disposable VMs. Exit zero is not detection evidence. `LNX-C2-0003` is a
  negative control, not a live fileless execution test.
- [Browser fixtures](desktop-ui/README.md) exercise the UI with synthetic
  replies. [Native desktop checks](desktop/README.md) distinguish isolated
  X11 layout from an installed GNOME guest.

No malware samples, ever. Generate test artifacts at runtime.

## Test VM guide

Use the [automated runner](#automated-runner) where the harness allows it.
The manual steps below explain how to prepare a disposable VM. Some tests
require a fresh runner instance; others require a separate offline console.
Image sources and prerequisites, checked 2026-12-12:
[../docs/research/2026-12-12-test-vm-images.md](../docs/research/2026-12-12-test-vm-images.md).

### What runs where

- **Workstation**: builds, lints, `cargo test` unit tests, building eBPF
  objects, anything that runs as your user and attaches nothing to the
  kernel.
- **Disposable VM only**: anything that needs root, loads eBPF programs,
  uses fanotify permission events, changes nftables rules, or enforces
  (kill, suspend, quarantine, exec deny, network block). Running the agent
  itself counts. When in doubt, use a VM.

### VM matrix

The support range comes from ADR-0011. All six vendors publish x86_64 and
aarch64 qcow2 cloud images with cloud-init.

| Distribution | Role | Kernel line | Images |
| --- | --- | --- | --- |
| Rocky Linux 9 | oldest kernel, RHEL family, SELinux | 5.14.0 el9 (backports) | [dl.rockylinux.org](https://dl.rockylinux.org/pub/rocky/9/images/) |
| Ubuntu 22.04 LTS | LTS, AppArmor | 5.15 | [cloud-images.ubuntu.com](https://cloud-images.ubuntu.com/jammy/current/) |
| Ubuntu 24.04 LTS | LTS, AppArmor | 6.8 | [cloud-images.ubuntu.com](https://cloud-images.ubuntu.com/noble/current/) |
| Debian 12 | LTS | 6.1 | [cloud.debian.org](https://cloud.debian.org/images/cloud/bookworm/latest/) |
| Debian 13 | stable | 6.12 | [cloud.debian.org](https://cloud.debian.org/images/cloud/trixie/latest/) |
| Fedora 45 | newest kernel, SELinux | 7.2 | [fedoraproject.org](https://fedoraproject.org/cloud/download) |

All six kernels have BTF and fanotify permission events. `bpf` is in the
default LSM list on Rocky, Debian and Fedora, but not on Ubuntu. "Fedora
current" moves: update the row and the research note when a new Fedora
release ships.

Image and checksum files (x86_64; for aarch64 use the `aarch64` or `arm64`
file next to it):

- Rocky 9: `x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2`, checksum
  `CHECKSUM` (SHA-256), signature `CHECKSUM.asc`.
- Ubuntu: `jammy-server-cloudimg-amd64.img` or
  `noble-server-cloudimg-amd64.img` (qcow2), checksum `SHA256SUMS`,
  signature `SHA256SUMS.gpg`.
- Debian: `debian-12-genericcloud-amd64.qcow2` or
  `debian-13-genericcloud-amd64.qcow2`, checksum `SHA512SUMS`. Debian
  publishes no signature for cloud images; rely on HTTPS.
- Fedora 45: `Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2` in
  `https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/`,
  checksum `Fedora-Cloud-45-1.4-x86_64-CHECKSUM` (SHA-256, signed inline).

Signature commands and key fingerprints are in the research note. Use the
vendor hosts above, not third-party mirrors.

### Host prerequisites

- Linux host with KVM: your user can read and write `/dev/kvm` (usually
  through the `kvm` group). Without KVM, replace `-accel kvm -cpu host`
  with `-accel tcg -cpu max`; it works but is slow.
- QEMU: `qemu-system-x86_64` and `qemu-img` (packages `qemu-system-x86`
  and `qemu-utils` on Debian and Ubuntu, `qemu-system-x86-core` and
  `qemu-img` on Fedora).
- A tool to build the cloud-init seed image: `cloud-localds` (package
  `cloud-image-utils` on Debian and Ubuntu, `cloud-utils-cloud-localds`
  on Fedora), or `xorriso`, or `genisoimage`.
- OpenSSH client (`ssh`, `ssh-keygen`, `scp`), `curl`, coreutils
  (`sha256sum`, `sha512sum`) and `gpgv` for signatures.
- Disk: 0.3 to 0.7 GB per cached image plus a few GB per running VM.
  RAM: 4 GiB per VM with the command below.

### Create, use and destroy a disposable VM

Example: Debian 13 on x86_64. For another matrix entry change `BASE`,
`IMG` and the checksum line. Everything lives in a cache directory outside
the repository; replace `<name>` with the project name or keep it as is.

1. Download and verify the pristine image once per image version. It is
   made read-only so nothing writes to it.

```sh
CACHE="${XDG_CACHE_HOME:-$HOME/.cache}/<name>-test-vms"
mkdir -p "$CACHE/images" && cd "$CACHE/images"
BASE=https://cloud.debian.org/images/cloud/trixie/latest
IMG=debian-13-genericcloud-amd64.qcow2
curl -fLO "$BASE/$IMG"
curl -fLO "$BASE/SHA512SUMS"
sha512sum -c --ignore-missing SHA512SUMS && chmod a-w "$IMG"
```

To refresh the image later, delete it first (`rm -f "$IMG"`).

2. Create a run directory, a qcow2 overlay backed by the pristine image,
   a fresh SSH key and the cloud-init seed. The key is made for this run
   only and dies with it. No password is set; password login stays off.

```sh
RUN="$(mktemp -d "$CACHE/run.XXXXXX")" && cd "$RUN"
qemu-img create -f qcow2 -F qcow2 -b "$CACHE/images/$IMG" disk.qcow2 20G
ssh-keygen -q -t ed25519 -N '' -C test-vm -f ./id_ed25519
cat > meta-data <<EOF
instance-id: $(basename "$RUN")
local-hostname: testvm
EOF
cat > user-data <<EOF
#cloud-config
users:
  - name: tester
    shell: /bin/bash
    lock_passwd: true
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys:
      - $(cat ./id_ed25519.pub)
ssh_pwauth: false
EOF
cloud-localds seed.iso user-data meta-data
```

Without `cloud-localds`, build the same seed with
`xorriso -as mkisofs -output seed.iso -volid cidata -joliet -rock user-data meta-data`
(or `genisoimage` with the same arguments).

3. Boot it in the background. User-mode networking only, with SSH
   forwarded to a port bound to `127.0.0.1`. Use another free port for
   each VM that runs at the same time.

```sh
qemu-system-x86_64 \
  -machine q35 -accel kvm -cpu host -smp 2 -m 4G \
  -drive file=disk.qcow2,if=virtio,format=qcow2 \
  -drive file=seed.iso,if=virtio,format=raw,readonly=on \
  -nic user,model=virtio-net-pci,hostfwd=tcp:127.0.0.1:2222-:22 \
  -display none -serial file:console.log \
  -daemonize -pidfile qemu.pid
```

The command uses QEMU's default BIOS firmware. All six x86_64 images
booted with it on 2026-12-12 (P0.2.7); none needs UEFI firmware. The seed
creates only `tester`; the images' default users (`ubuntu`, `fedora`, ...)
are not created.

4. Wait for SSH, copy the built artifacts in, and log in. Set `ART` to the
   directory that holds the test binaries. The loop stops if QEMU exits;
   boot messages go to `console.log`.

```sh
SSH="ssh -i ./id_ed25519 -p 2222 -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 -o UserKnownHostsFile=./known_hosts -o StrictHostKeyChecking=accept-new tester@127.0.0.1"
until $SSH true 2>/dev/null; do kill -0 "$(cat qemu.pid 2>/dev/null)" 2>/dev/null || break; sleep 5; done
ART=/path/to/artifacts
scp -r -i ./id_ed25519 -P 2222 -o UserKnownHostsFile=./known_hosts "$ART" tester@127.0.0.1:
$SSH
```

5. Reset or snapshot. Pick one:

   - Discard all changes: stop the VM, `rm disk.qcow2`, and repeat the
     `qemu-img create` line from step 2. The pristine image never changes.
   - Throwaway boot: add `-snapshot` to the QEMU command. Writes go to
     temporary files and the overlay stays as it was.
   - Named checkpoint inside a run, with the VM stopped:
     `qemu-img snapshot -c clean disk.qcow2` to save,
     `qemu-img snapshot -a clean disk.qcow2` to go back.

6. Destroy it after every run:

```sh
kill "$(cat "$RUN/qemu.pid")"
cd "$CACHE" && rm -rf "$RUN"
```

#### aarch64

On an aarch64 host use `qemu-system-aarch64 -machine virt -accel kvm -cpu
host` with the `arm64` or `aarch64` image and UEFI firmware passed with
`-bios` (package `qemu-efi-aarch64` on Debian and Ubuntu, file
`/usr/share/qemu-efi-aarch64/QEMU_EFI.fd`; `edk2-aarch64` on Fedora). The
drives, seed and network options stay the same. On an x86_64 host the same
command with `-accel tcg -cpu max` emulates aarch64; slow, but enough to
check that a program loads.

### Checks before testing

Run inside the VM after login. Record the output with the test results.

```sh
uname -r
ls -l /sys/kernel/btf/vmlinux
stat -fc %T /sys/fs/cgroup/
grep -E '^CONFIG_FANOTIFY(_ACCESS_PERMISSIONS)?=' "/boot/config-$(uname -r)"
sudo cat /sys/kernel/security/lsm; echo
sudo cat /sys/kernel/security/lockdown
systemctl --version | head -n 1
```

Expected on every matrix entry: the kernel line from the table, a
`vmlinux` file, `cgroup2fs` and both fanotify options `=y`. Lockdown
should read `[none]`, since these VMs boot without Secure Boot; another
mode restricts some eBPF features. The LSM list contains `bpf` except on
Ubuntu; tests that need BPF LSM there must add `bpf` to the
`lsm=` kernel parameter. Record differences with the test evidence before
testing. Results of the first boot of every entry:
[../docs/research/2026-12-12-vm-test-runners.md](../docs/research/2026-12-12-vm-test-runners.md).

### Safety rules

- Never run privileged, eBPF, fanotify permission or enforcement tests on
  a workstation, least of all one with enforcement on. A wrong rule can
  kill your session, block exec or cut the network.
- Network: user-mode networking (`-nic user`) only. No bridged or tap
  networking by default. Forward only SSH, only on `127.0.0.1`. Network
  tests use documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`,
  `203.0.113.0/24`, `2001:db8::/32`) and `example.com`. For socket and
  detection acceptance require `restrict=on` too. Forwarding only SSH does
  **not** prevent outbound connections. Check [runner limits](../scripts/README.md#vm-test-runner)
  before booting.
- No host directory mounted read-write into a VM. Copy artifacts in with
  `scp`; copy results out the same way.
- No malware samples, ever, in the VM, the repository or the cache.
  Generate test artifacts at runtime (EICAR-style strings, fake keys) or use
  the benign emulations in `scenarios/`.
- VMs are disposable: a new overlay and a new SSH key for every run, and
  the run directory is deleted afterwards. Never reuse a VM that ran
  enforcement tests for anything else.
- Keys and passwords: never commit a VM key, never put a password in
  user-data or the repository.
- Images and overlays live in `${XDG_CACHE_HOME:-$HOME/.cache}/<name>-test-vms`,
  never in the repository. `.gitignore` covers `*.qcow2`, `*.img`,
  `*.iso`, the key name (`id_ed25519*`) and `*.log` as a safety net; still
  do not create them in the tree.
- Resources: each VM above takes 2 vCPUs and 4 GiB of RAM; the overlay
  grows up to 20 GiB. After a crash, find leftover VMs with
  `pgrep -a qemu-system` and remove stale `run.*` directories from the
  cache.

### Automated runner

`scripts/vm-test.sh` (ADR-0019) runs the procedure above for one matrix
entry and one command: verify the image, boot an overlay, copy artifacts
in, run the command as root, destroy the VM. Details, options and exit
codes: [../scripts/README.md](../scripts/README.md#vm-test-runner).

```sh
sh scripts/vm-test.sh --check rocky9 -- uname -r
sh scripts/vm-test.sh fedora ./build/probe -- ./probe --once
```

The additional `arch` (Arch Linux) and `centos9` (CentOS Stream 9) entries
are for installer testing, not changes to the six-kernel matrix. Use the
same NoCloud seed and disposable overlays. Allow about 1.3 GB for the
CentOS disk alone. See [installer image provenance and refresh notes](../docs/research/2026-12-16-installer-vm-images.md).
For installer checks use the [portable CLI harness](integration/README.md#portable-clish),
not just a successful boot. The separate [Wave 10 check](integration/README.md#wave10py)
uses a fresh Debian 13 KVM guest for installed CLI scans, coverage and alert
replay. It does not exercise the desktop. The [capability probe](integration/README.md#capability-probesh)
uses the matching source rules directory and a separate host manifest digest.

`--check` runs the "Checks before testing" list and prints one line per
check; record that output and the summary line with the test results. The
cache defaults to `${XDG_CACHE_HOME:-$HOME/.cache}/syte-test-vms`
(`--cache` or `VM_TEST_CACHE` to change it).

The [CI workflow](../.github/workflows/ci.yml) builds and tests the Rust
workspace. Its `vm` job runs runner and build-guard checks, then checks
Rocky 9 with `--check` and `uname -r`. Only Fedora runs the
[live alert harness](integration/README.md#live-alertsh), with the checked
sensor from the same workflow. This is not a run of every scenario or
matrix entry. Other guest harnesses, browser fixtures and installed desktop
acceptance are separate manual checks.

## Test adequacy

Mutation testing checks that the unit tests fail when the code is wrong:
[cargo-mutants](https://mutants.rs/) changes one expression at a time and
runs the crate's tests; a mutant no test fails on is behaviour nothing
checks. It is a developer tool, never a dependency. Method, scores and the
classification of every missed mutant:
[../docs/research/2026-12-12-test-adequacy.md](../docs/research/2026-12-12-test-adequacy.md).
Run it per crate before a phase ends (P1.5.3 does `engine` and `agent`).

```sh
export PATH="$HOME/.cargo/bin:$PATH"
SCRATCH=<a directory on disk with a few GB free>   # see below
TOOLS="$SCRATCH/cargo-mutants"
OUT="$SCRATCH/mutants-out"
cargo install --locked cargo-mutants --version 27.1.0 --root "$TOOLS"
export PATH="$TOOLS/bin:$PATH"
cargo mutants --list -p syte-store            # what would be tried
(
  export TMPDIR="$SCRATCH"
  unset CARGO_TARGET_DIR
  ulimit -v 4194304
  for p in syte-common syte-store syte-sensor-linux; do
    cargo mutants -p "$p" -j 4 --no-shuffle --timeout 20 -o "$OUT/$p"
  done
)
```

- `-o` keeps `mutants.out/` out of the tree; each job builds in its own
  copy of the tree under `$TMPDIR` (point `TMPDIR` at a directory on
  disk with a few GB free, not at a RAM-backed `/tmp`; unset
  `CARGO_TARGET_DIR` so the jobs do not share one).
- `syte-agent` and `syte-ctl`: each crate's integration
  tests run the other's binary, so add the other package to every cargo
  command, and keep `TMPDIR` short (the tests make unix sockets under
  it, and a socket path has at most 107 bytes; about 40 characters for
  `TMPDIR` leave room):

  ```sh
  cargo mutants -p syte-agent --cargo-arg=--package=syte-ctl \
    -j 4 --no-shuffle --timeout 30 -o "$OUT/syte-agent"
  cargo mutants -p syte-ctl --cargo-arg=--package=syte-agent \
    -j 4 --no-shuffle --timeout 30 -o "$OUT/syte-ctl"
  ```

  Afterwards stop any `syte-agent` or `syte-ctl` process
  whose command line names `$TMPDIR` and remove the leftover
  `syte-agent-*` and `syte-ctl-*` directories there:
  mutants that break the agent's signal handling or make a test time out
  skip the tests' cleanup.
- Every wait in the agent and ctl tests gives up after 10 s (`WAIT` in
  their support code), so a wrong build fails with a message before the
  30 s limit. On a host so loaded that the unmutated tests take several
  times their usual 3 s, a wait can expire under a harmless mutant (a
  false catch) or the whole run can pass 30 s (a false timeout): re-run
  doubtful mutants alone with `-f <file> --re <name>` and `-j 1`.
- `ulimit -v` caps each process at 4 GiB: some mutants make a test
  allocate in an endless loop, and without the cap they can exhaust the
  host's memory before their timeout.
- `syte-engine` needs `--timeout 150`: its unmutated tests take
  about 35 s in a debug build (the hostile-input and scale tests), so with
  20 s every mutant the tests do not catch early is a timeout, not a miss. A full run is about 100 minutes with
  `-j 4`. Keep 5 GB free for the job copies, and search the mutant logs
  for `os error 122` or `No space left` afterwards: a build that runs out
  of space is recorded as an unviable mutant.
- Results: `$OUT/<package>/mutants.out/missed.txt` (mutants no test
  caught), `caught.txt`, `timeout.txt`, `unviable.txt` (did not
  compile) and `outcomes.json`. Score: caught / (caught + missed).
- Every missed mutant is either fixed with a test or classified in the
  research note (equivalent, unreachable or defensive, display only).
- Mutation testing sees only changes to existing code. It does not find
  a missing check, a wrong specification or anything only an
  integration or privileged test can show.
