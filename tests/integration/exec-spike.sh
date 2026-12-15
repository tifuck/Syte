#!/bin/sh
# P1.1.1: loads the exec-spike eBPF object as root, starts one benign
# `/usr/bin/sleep 2` as uid and gid 65534 and checks its exec record against
# /proc. Read-only. Disposable VMs only (tests/README.md):
#
#   sh scripts/vm-test.sh <entry> <exec-spike object> <exec_spike reader> \
#       tests/integration/exec-spike.sh -- sh exec-spike.sh <object sha256>
#
# Runs in the artifacts directory, which holds exec-spike, exec_spike and
# this script. The expected SHA-256 comes from the host: the object is not
# loaded unless it matches. Exit status: 2 usage, 1 a failed check or
# precondition, otherwise the reader's (0 when all checks pass).
set -u

case ${1-} in
*[!0-9a-f]* | '') bad=1 ;;
*) bad=$((${#1} != 64)) ;;
esac
if [ $# -ne 1 ] || [ "$bad" -ne 0 ]; then
	echo "usage: sh exec-spike.sh <sha256 of exec-spike, 64 lowercase hex>" >&2
	exit 2
fi

echo "--- system"
grep '^PRETTY_NAME=' /etc/os-release
echo "kernel: $(uname -r)"
if [ ! -r /sys/kernel/btf/vmlinux ]; then
	echo "FAIL kernel BTF /sys/kernel/btf/vmlinux not readable"
	exit 1
fi
echo "PASS kernel BTF readable"
echo "--- object"
got=$(sha256sum exec-spike | cut -d' ' -f1)
if [ "$got" != "$1" ]; then
	echo "FAIL exec-spike sha256 $got, expected $1"
	exit 1
fi
echo "PASS exec-spike sha256 $got"
echo "--- reader"
exec ./exec_spike --in-disposable-vm ./exec-spike
