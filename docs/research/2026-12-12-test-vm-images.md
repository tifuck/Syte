# Test VM images for the ADR-0011 matrix

- Date: 2026-12-12
- Task: P0.2.4
- Status: complete

## Question

Privileged tests (root, eBPF, fanotify permission events, nftables,
enforcement) run only in disposable VMs. For each entry of the ADR-0011
matrix (Rocky Linux 9, Ubuntu 22.04, Ubuntu 24.04, Debian 12, Debian 13,
current Fedora): where is the official cloud image and its checksum and
signature, which kernel line does it ship, and does the kernel have BTF,
fanotify permission events, cgroup v2 and `bpf` in its default LSM list?
Which architectures are published? The test VM guide in `tests/README.md`
builds on this.

All pages and files below were fetched on 2026-12-12. Only index pages,
checksum files, package manifests, signing keys and kernel config files
were downloaded; no image was downloaded or booted.

## Summary

- All six vendors publish x86_64 and aarch64 qcow2 cloud images with
  cloud-init, plus a checksum file. Ubuntu, Rocky and Fedora sign the
  checksum file; the signatures verified today. Debian publishes no
  signature for cloud images.
- Kernel lines in the current images: Rocky 9.9 5.14.0 (el9_9 builds),
  Ubuntu 22.04 5.15, Ubuntu 24.04 6.8, Debian 12 6.1, Debian 13 6.12,
  Fedora 45 7.2. Fedora 45 (released 2026-11-03) is the current Fedora.
- Every kernel config sets `CONFIG_DEBUG_INFO_BTF=y`,
  `CONFIG_FANOTIFY_ACCESS_PERMISSIONS=y` and `CONFIG_BPF_LSM=y`, so
  `/sys/kernel/btf/vmlinux` and fanotify permission events are expected on
  all six (inferred from config; not observed in a booted VM).
- `bpf` is in the default `CONFIG_LSM` list on Rocky 9, Debian 12 and 13,
  and Fedora 45; not on Ubuntu 22.04 or 24.04, where BPF LSM needs an
  `lsm=` boot parameter.
- cgroup v2 is the vendor default on RHEL 9 (so Rocky 9), Ubuntu since
  21.10, Debian since 11 and Fedora since 31.

## Findings

### Images, checksums and signatures

Rocky Linux 9 (9.9, image build 20261112):

- x86_64: https://dl.rockylinux.org/pub/rocky/9/images/x86_64/ has
  `Rocky-9-GenericCloud-Base.latest.x86_64.qcow2` (649 MB), per-file
  `.CHECKSUM` and `.CHECKSUM.asc`, and a directory `CHECKSUM` (SHA-256,
  BSD format) with `CHECKSUM.asc`.
- aarch64: https://dl.rockylinux.org/pub/rocky/9/images/aarch64/ has
  `Rocky-9-GenericCloud-Base.latest.aarch64.qcow2` with the same files.
- Signing key: https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-9,
  fingerprint `21CB 256A E16F C54C 6E65 2949 702D 426D 350D 275D` ("Rocky
  Enterprise Software Foundation - Release key 2022"). `gpgv` reported a
  good signature on the x86_64 `CHECKSUM`.
- cloud-init is in the image package list of the r9 kickstart:
  https://git.resf.org/sig_core/kickstarts/raw/branch/r9/Rocky-9-GenericCloud-Base.ks
  The Rocky cloud-init guide boots a GenericCloud image with a NoCloud
  seed and a qcow2 backing file (shown for Rocky 10):
  https://docs.rockylinux.org/guides/virtualization/cloud-init/02_first_contact/

Ubuntu 22.04 LTS (jammy, image 20261109) and 24.04 LTS (noble, image
20261017):

- https://cloud-images.ubuntu.com/jammy/current/ and
  https://cloud-images.ubuntu.com/noble/current/ have
  `<release>-server-cloudimg-amd64.img` and `-arm64.img` ("QCow2 UEFI/GPT
  Bootable disk image"), `SHA256SUMS` and `SHA256SUMS.gpg`. Jammy also has
  a `-disk-kvm.img` with the `linux-kvm` kernel; the guide uses the
  standard image.
- Signing key "UEC Image Automatic Signing Key <cdimage@ubuntu.com>",
  fingerprint `D2EB 4462 6FDD C30B 513D 5BB7 1A5D 6C4C 7DB8 7C81`, fetched
  from the Ubuntu keyserver:
  https://keyserver.ubuntu.com/pks/lookup?op=get&search=0xD2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81
  `gpgv` reported a good signature on noble `SHA256SUMS`. No Canonical page
  listing this fingerprint for cloud images was found (unverified beyond
  the keyserver and the good signature). Checksum and signature file
  names: https://ubuntu.com/tutorials/how-to-verify-ubuntu
- cloud-init is in both image manifests (`cloud-init 26.1-0ubuntu1`).

Debian 12 (bookworm) and 13 (trixie), image build 20261209-2687:

- https://cloud.debian.org/images/cloud/bookworm/latest/ and
  https://cloud.debian.org/images/cloud/trixie/latest/ have
  `debian-<12|13>-genericcloud-amd64.qcow2` and `-arm64.qcow2` plus
  `SHA512SUMS`. Neither `latest/` nor the dated directory
  https://cloud.debian.org/images/cloud/bookworm/20261209-2687/ has a
  signature file; only HTTPS protects the checksum.
- The per-image `.json` files list the packages, including `cloud-init`
  and the kernel (below).
- The `generic` images carry the standard kernel
  (`linux-image-6.1.0-58-amd64` in
  https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-generic-amd64.json);
  `genericcloud` carries the `cloud` kernel flavour, which the guide uses.

Fedora 45:

- Release date 2026-11-03: https://fedoraproject.org/cloud/download
  The releases index has no newer release than 45:
  https://download.fedoraproject.org/pub/fedora/linux/releases/
- x86_64:
  https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images/
  has `Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2` and
  `Fedora-Cloud-45-1.4-x86_64-CHECKSUM` (clearsigned, SHA-256). aarch64:
  https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/aarch64/images/
  The guide uses `Generic`, not the `UEFI-UKI` variant.
- Key file https://fedoraproject.org/fedora.gpg (named on the download
  page). `gpgv` reported a good signature by "Fedora (45)", key
  `4F50A6114CD5C6976A7F1179655A4B02F577861E`.
- cloud-init is in the cloud image definition:
  https://forge.fedoraproject.org/releng/fedora-kiwi-descriptions/raw/branch/f45/teams/cloud/cloud.xml
- dl.fedoraproject.org shows a bot challenge to some web readers; `curl`
  fetched the index and checksum normally.

Signature commands, run today against the checksum files only:

```sh
# Ubuntu (noble shown)
curl -fsSL -o ubuntu-cloud.asc 'https://keyserver.ubuntu.com/pks/lookup?op=get&search=0xD2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81'
gpg --show-keys --with-fingerprint ubuntu-cloud.asc
gpg --dearmor -o ubuntu-cloud.gpg ubuntu-cloud.asc
gpgv --keyring ./ubuntu-cloud.gpg SHA256SUMS.gpg SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS

# Rocky 9 (x86_64 directory CHECKSUM)
curl -fsSLO https://dl.rockylinux.org/pub/rocky/RPM-GPG-KEY-Rocky-9
gpg --show-keys --with-fingerprint RPM-GPG-KEY-Rocky-9
gpg --dearmor -o rocky9.gpg RPM-GPG-KEY-Rocky-9
gpgv --keyring ./rocky9.gpg CHECKSUM.asc CHECKSUM
sha256sum -c --ignore-missing CHECKSUM

# Fedora 45 (command from the Fedora download page)
curl -fsSLO https://fedoraproject.org/fedora.gpg
gpgv --keyring ./fedora.gpg --output - Fedora-Cloud-45-1.4-x86_64-CHECKSUM | sha256sum -c --ignore-missing
```

Compare the fingerprint that `gpg --show-keys` prints with this note
before trusting a key.

### Kernel in the current images

- Rocky 9.9: BaseOS lists `kernel-5.14.0-741.22.1.el9_9` up to
  `kernel-5.14.0-741.34.1.el9_9`:
  https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os/Packages/k/
  Rocky publishes no image manifest, so the exact build inside the
  20261112 image is unverified.
- Ubuntu 22.04: `linux-image-5.15.0-203-generic` (amd64 and arm64), from
  https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.manifest
  and the `arm64` manifest next to it.
- Ubuntu 24.04: `linux-image-6.8.0-147-generic` (amd64 and arm64), from
  https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.manifest
- Debian 12: `linux-image-6.1.0-58-cloud-amd64` version `6.1.194-1` (arm64
  the same), from
  https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.json
- Debian 13: `linux-image-6.12.121+deb13-cloud-amd64` version
  `6.12.121-1` (arm64 the same), from
  https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.json
- Fedora 45: the release repository has `kernel-7.2.11-300.fc45`:
  https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Everything/x86_64/os/Packages/k/
  The image package list was not checked (unverified that the image has
  exactly this build).

### Kernel configuration

Values read from vendor kernel config sources. The sources are branch
heads or nearby package versions, not the exact build in each image;
marked per row.

| Kernel | `DEBUG_INFO_BTF` | `FANOTIFY_ACCESS_PERMISSIONS` | `BPF_LSM` | Default `CONFIG_LSM` |
| --- | --- | --- | --- | --- |
| Rocky 9 (5.14.0-741.34.1) | y | y | y | `landlock,lockdown,yama,integrity,selinux,bpf` |
| Ubuntu 22.04 (5.15) | y | y | y | `landlock,lockdown,yama,integrity,apparmor` |
| Ubuntu 24.04 (6.8) | y | y | y | `landlock,lockdown,yama,integrity,apparmor` |
| Debian 12 (6.1.176-1) | y | y | y | `landlock,lockdown,yama,loadpin,safesetid,integrity,apparmor,selinux,smack,tomoyo,bpf` |
| Debian 13 (6.12.117-1) | y | y | y | same plus `ipe` |
| Fedora 45 (f45 branch) | y | y | y | `lockdown,yama,integrity,selinux,bpf,landlock,ipe` |

Sources:

- Rocky 9, x86_64 config at the r9 branch head (spec version
  5.14.0-741.34.1):
  https://git.rockylinux.org/staging/rpms/kernel/-/raw/r9/SOURCES/kernel-x86_64-rhel.config
  and https://git.rockylinux.org/staging/rpms/kernel/-/raw/r9/SPECS/kernel.spec
  The CentOS Stream 9 config has the same values (upstream of RHEL, not
  Rocky): https://gitlab.com/redhat/centos-stream/rpms/kernel/-/raw/c9s/kernel-x86_64-rhel.config
  The aarch64 config was not checked.
- Ubuntu 22.04, annotations for amd64 and arm64 at the jammy branch head:
  https://git.launchpad.net/~ubuntu-kernel/ubuntu/+source/linux/+git/jammy/plain/debian.master/config/annotations
  (fetched with `curl`; git.launchpad.net refuses some web readers).
- Ubuntu 24.04, annotations for amd64 and arm64 in the current noble
  source package `linux 6.8.0-155.155` (newer than the image's 6.8.0-147):
  https://launchpad.net/ubuntu/+archive/primary/+sourcefiles/linux/6.8.0-155.155/linux_6.8.0-155.155.diff.gz
- Debian 12 and 13: common options in
  https://sources.debian.org/data/main/l/linux/6.1.176-1/debian/config/config
  and https://sources.debian.org/data/main/l/linux/6.12.117-1/debian/config/config;
  BTF in
  https://sources.debian.org/data/main/l/linux/6.1.176-1/debian/config/amd64/config,
  https://sources.debian.org/data/main/l/linux/6.1.176-1/debian/config/arm64/config,
  https://sources.debian.org/data/main/l/linux/6.12.117-1/debian/config/amd64/config
  and https://sources.debian.org/data/main/l/linux/6.12.117-1/debian/config/arm64/config.
  The cloud flavour overrides change none of these options:
  https://sources.debian.org/data/main/l/linux/6.1.176-1/debian/config/config.cloud,
  https://sources.debian.org/data/main/l/linux/6.1.176-1/debian/config/amd64/config.cloud-amd64,
  https://sources.debian.org/data/main/l/linux/6.1.176-1/debian/config/arm64/config.cloud-arm64,
  https://sources.debian.org/data/main/l/linux/6.12.117-1/debian/config/config.cloud,
  https://sources.debian.org/data/main/l/linux/6.12.117-1/debian/config/amd64/config.cloud-amd64
  and https://sources.debian.org/data/main/l/linux/6.12.117-1/debian/config/arm64/config.cloud-arm64.
  The images carry newer security builds (6.1.194, 6.12.121).
- Fedora 45, x86_64 and aarch64 configs at the f45 branch head:
  https://src.fedoraproject.org/rpms/kernel/raw/f45/f/kernel-x86_64-fedora.config
  and https://src.fedoraproject.org/rpms/kernel/raw/f45/f/kernel-aarch64-fedora.config

Meaning (our reasoning): `CONFIG_LSM` is the boot-time default list; a
boot loader `lsm=` parameter overrides it. Whether any image sets `lsm=`
was not checked, so the guide checks `/sys/kernel/security/lsm` in the VM.
Lockdown restricts BPF and kprobes when active:
https://man7.org/linux/man-pages/man7/kernel_lockdown.7.html

### cgroup v2 default

- RHEL 9: "cgroup-v2 enabled by default in RHEL 9" (Rocky 9 rebuilds RHEL
  9; inferred for Rocky):
  https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/9.0_release_notes/new-features
- Ubuntu 21.10: "systemd is being switched to the 'unified' cgroup
  hierarchy (cgroup v2) by default":
  https://discourse.ubuntu.com/t/impish-indri-release-notes/21951
  (22.04 and 24.04 inherit it; inferred).
- Debian 11: "In bullseye, systemd defaults to using control groups v2":
  https://www.debian.org/releases/bullseye/amd64/release-notes.en.txt
  (12 and 13 inherit it; inferred, no reversal found in the 13 release
  notes: https://www.debian.org/releases/trixie/release-notes/).
- Fedora 31 change "Fedora 31 to use CgroupsV2 by default":
  https://fedoraproject.org/wiki/Changes/CGroupsV2

### Host tooling

- `qemu-img create ... [-b BACKING_FILE [-F BACKING_FMT]] FILENAME [SIZE]`
  and `qemu-img snapshot -c/-a/-l`:
  https://www.qemu.org/docs/master/tools/qemu-img.html
- `-snapshot` writes to temporary files and leaves the disk image
  unchanged; `hostfwd=tcp:[hostaddr]:hostport-[guestaddr]:guestport` binds
  a forward to one host address:
  https://www.qemu.org/docs/master/system/invocation.html
- NoCloud seed: a vfat or iso9660 filesystem labelled `CIDATA` (the
  example uses `genisoimage -volid cidata`) holding `user-data` and
  `meta-data`; `users` with `lock_passwd` and `ssh_authorized_keys`:
  https://docs.cloud-init.io/en/latest/reference/datasources/nocloud.html
  and https://docs.cloud-init.io/en/latest/reference/modules.html
- Packages: `cloud-localds` is in Debian `cloud-image-utils`
  (https://packages.debian.org/trixie/amd64/cloud-image-utils/filelist)
  and Fedora `cloud-utils-cloud-localds`
  (https://packages.fedoraproject.org/pkgs/cloud-utils/cloud-utils/);
  `qemu-img` is in Debian `qemu-utils`
  (https://packages.debian.org/trixie/amd64/qemu-utils/filelist) and
  Fedora `qemu-img` (https://packages.fedoraproject.org/pkgs/qemu/qemu-img/);
  `qemu-system-x86_64` is in Debian `qemu-system-x86`
  (https://packages.debian.org/trixie/qemu-system-x86) and Fedora
  `qemu-system-x86-core`
  (https://packages.fedoraproject.org/pkgs/qemu/qemu-system-x86-core/).
  aarch64 UEFI firmware: Debian `qemu-efi-aarch64` with
  `/usr/share/qemu-efi-aarch64/QEMU_EFI.fd`
  (https://packages.debian.org/trixie/all/qemu-efi-aarch64/filelist) and
  Fedora `edk2-aarch64`
  (https://packages.fedoraproject.org/pkgs/edk2/edk2-aarch64/). Ubuntu 24.04
  has `qemu-system-x86` (https://packages.ubuntu.com/noble/qemu-system-x86),
  `qemu-utils` (https://packages.ubuntu.com/noble/qemu-utils) and
  `cloud-image-utils` (https://packages.ubuntu.com/noble/cloud-image-utils);
  Ubuntu `qemu-efi-aarch64` is assumed to match Debian (unverified, the
  package page timed out).

### Validation of the guide commands

On an x86_64 Linux workstation with QEMU 10.2.1, without root, the guide's
steps were run with a 64 MiB empty qcow2 standing in for the cloud image:
checksum and `chmod`, overlay creation (`qemu-img info --backing-chain`
shows the backing file), key generation, user-data and meta-data, seed
ISO with `xorriso` (volume id `cidata`), the `qemu-system-x86_64` command
with KVM (it started and listened on the forwarded port on `127.0.0.1`
only), the SSH wait loop exiting once QEMU was gone, `qemu-img snapshot
-c/-l/-a`, a `-snapshot` start, and the destroy step. No cloud image was
booted, so cloud-init, SSH login and the in-VM checks are untested; the
in-VM check commands were run on the host and work.

## Implications

- The matrix in `tests/README.md` uses these images. Rocky 9 and Fedora 45
  are the oldest and newest kernels for P1.1.2.
- BTF and fanotify permission events need no extra setup on any entry.
- BPF LSM work (P7.3.5) on Ubuntu needs `bpf` added to `lsm=`; the
  capability probe (P1.4.3) must read the active list, not the config.
- Debian checksums are unsigned; the P0.2.7 runner should pin image
  checksums it has seen, or accept HTTPS-only trust for Debian.

## Follow-up

- P0.2.7: automate the procedure; boot every entry once and record the
  in-VM check output (first real boot of these images).
- Replace the Fedora row when Fedora 46 ships; review this note when a
  matrix distribution reaches end of life (ADR-0011).
