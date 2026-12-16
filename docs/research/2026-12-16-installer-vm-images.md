# Arch Linux and CentOS Stream installer guests

- Date: 2026-12-16
- Task: P0.2.12
- Status: complete

## Question

Which vendor x86_64 qcow2 images can extend the installer tests without
changing the kernel matrix or relaxing the [runner's checks](../decisions/0019-vm-test-runner-sh-qemu-cloud-init.md)?

## Summary

- Arch signs the dated cloud image checksum. Its signature verified with
  the arch-boxes release key. The undated checksum has no such sidecar.
- CentOS Stream 9 publishes SHA-256 over HTTPS, not a signature for this
  cloud image. Pin the dated image digest as well as checking live metadata.
- Both builds have evidence for BIOS and cloud-init. This was metadata-only
  research: neither disk was downloaded, hashed or booted.

## Findings

### Arch Linux

The [Arch downloads page](https://archlinux.org/download/) points to
arch-boxes. The [ArchWiki](https://wiki.archlinux.org/title/Arch_Linux_on_a_VPS#Official_Arch_Linux_cloud_image)
identifies `cloudimg` (not `basic`) as the cloud-init image. The project's
[CI configuration](https://gitlab.archlinux.org/archlinux/arch-boxes/-/raw/master/.gitlab-ci.yml)
includes `test-cloudimg-qemu-bios` with a virtio `cidata` seed.

The [dated mirror directory](https://geo.mirror.pkgbuild.com/images/v20261215.640028/)
provides `Arch-Linux-x86_64-cloudimg-20261215.640028.qcow2`, its
[GNU SHA-256 file](https://geo.mirror.pkgbuild.com/images/v20261215.640028/Arch-Linux-x86_64-cloudimg-20261215.640028.qcow2.SHA256)
and [detached checksum signature](https://geo.mirror.pkgbuild.com/images/v20261215.640028/Arch-Linux-x86_64-cloudimg-20261215.640028.qcow2.SHA256.sig).
Do not substitute the undated `cloudimg.qcow2.sig`: it signs the disk,
not the checksum file.

`gpg --show-keys --with-subkey-fingerprint` on the armored release key in
[Arch's README](https://gitlab.archlinux.org/archlinux/arch-boxes/-/raw/master/README.md)
identified primary `1B9A16984A4E8CB448712D2AE0B78BF4326C6F8F` and signing
subkey `656E4C5AC1CC3B86E539D97E343635A6859A9174`. After dearmoring that
README, `gpgv --status-fd 1` on the signature and checksum reported `VALIDSIG`
with that subkey and primary. The signed file lists SHA-256
`3de1de012f79d1a1f7b06be245563f37074f02502361016419e3dcb35e64cb29`.

### CentOS Stream 9

[CentOS](https://www.centos.org/download/) lists support through 2027-05-31
and publishes GenericCloud images. The [x86_64 directory](https://cloud.centos.org/centos/9-stream/x86_64/images/)
lists `CentOS-Stream-GenericCloud-9-20261215.0.x86_64.qcow2`. Its
[per-file SHA256SUM](https://cloud.centos.org/centos/9-stream/x86_64/images/CentOS-Stream-GenericCloud-9-20261215.0.x86_64.qcow2.SHA256SUM),
[directory CHECKSUM](https://cloud.centos.org/centos/9-stream/x86_64/images/CHECKSUM)
and [dated production compose checksum](https://composes.stream.centos.org/production/CentOS-Stream-9-20261215.0/compose/BaseOS/x86_64/images/CentOS-Stream-GenericCloud-9-20261215.0.x86_64.qcow2.SHA256SUM)
all list `fd6b277f092cef6552f7163b8bcafa51e89e7b0524f029fea09f76e845afc7ca`
in BSD format. No inline or detached signature was listed. These sources
share the same vendor; agreement is not independent authentication. The
[CentOS RPM keys](https://www.centos.org/keys/) do not attest this disk.

The [build manifest](https://kojihub.stream.centos.org/kojifiles/packages/CentOS-Stream-GenericCloud/9/20261215.0/images/CentOS-Stream-GenericCloud-9-20261215.0.x86_64.osbuild-manifest.json)
lists cloud-init 26.2, openssh-server, sudo, legacy `i386-pc` GRUB and a
10 GiB disk, within the runner's 20 GiB overlay.

## Implications

Use the existing [NoCloud](https://docs.cloud-init.io/en/latest/reference/datasources/nocloud.html)
ISO with root-level `user-data` and `meta-data` and volume label `cidata`.
[Cloud-init supports both distributions](https://docs.cloud-init.io/en/latest/reference/distros.html).
Keep the per-run SSH key and locked password. For CentOS require the
repository pin even with `--pin`; missing metadata must fail on cache hits too.

## Follow-up

Boot both disposable guests and check SSH, sudo, installer and cleanup
before claiming runtime coverage. Refresh dated entries before mirrors
prune them; recheck signatures or published digests at each refresh.
