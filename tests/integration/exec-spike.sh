#!/bin/sh
# P1.1.1: loads the exec-spike eBPF object as root, starts one benign
# `sleep 2` and checks its exec record against /proc. Read-only.
# Disposable VMs only (tests/README.md):
#
#   sh scripts/vm-test.sh <entry> <exec-spike object> <exec_spike example> \
#       tests/integration/exec-spike.sh -- sh exec-spike.sh
#
# Runs in the artifacts directory, which holds exec-spike, exec_spike and
# this script. Exit status: the harness's (0 all checks pass).
set -u

echo "--- system"
grep '^PRETTY_NAME=' /etc/os-release
echo "kernel: $(uname -r)"
ls -l /sys/kernel/btf/vmlinux
echo "--- object"
sha256sum exec-spike
echo "--- harness"
./exec_spike --in-disposable-vm ./exec-spike
