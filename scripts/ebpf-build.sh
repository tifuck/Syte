#!/bin/sh
# Build the P1.1.1 exec spike eBPF object and check its CO-RE relocations
# (ADR-0010). Builds nothing for the host and loads nothing into the kernel.
#
# Usage: sh scripts/ebpf-build.sh
#
# Required environment:
#   EBPF_TOOLCHAIN   rustup toolchain with rust-src whose LLVM major version
#                    matches bpf-linker's (a pinned nightly, for example
#                    nightly-YYYY-MM-DD); see crates/sensor-linux-ebpf/README.md
#   LIBBPF_INCLUDE   directory holding bpf/bpf_helpers.h and bpf/bpf_core_read.h
# Optional environment:
#   CLANG (clang), LLVM_OBJDUMP (llvm-objdump, LLVM 18 or later),
#   BPFTOOL (bpftool), VMLINUX_BTF (/sys/kernel/btf/vmlinux),
#   CARGO_TARGET_DIR (<repo>/target).
# bpf-linker must be on PATH.
#
# Output, under $CARGO_TARGET_DIR: bpfel-unknown-none/release/exec-spike (the
# object), ebpf-shim/ (vmlinux.h, shim bitcode, objdump listing, CO-RE lines,
# tool versions, SHA-256 of the object). Exit 0 only when the object has CO-RE
# records for both shim fields.
set -eu

: "${EBPF_TOOLCHAIN:?set EBPF_TOOLCHAIN to the pinned nightly with rust-src}"
: "${LIBBPF_INCLUDE:?set LIBBPF_INCLUDE to the directory holding bpf/bpf_helpers.h}"
clang=${CLANG:-clang}
objdump=${LLVM_OBJDUMP:-llvm-objdump}
bpftool=${BPFTOOL:-bpftool}
btf=${VMLINUX_BTF:-/sys/kernel/btf/vmlinux}

root=$(git rev-parse --show-toplevel)
target_dir=${CARGO_TARGET_DIR:-$root/target}
out=$target_dir/ebpf-shim
obj=$target_dir/bpfel-unknown-none/release/exec-spike
mkdir -p "$out"

{
	printf 'toolchain: %s\n' "$EBPF_TOOLCHAIN"
	rustc "+$EBPF_TOOLCHAIN" -vV | grep -E '^(release|commit-hash|LLVM version):'
	bpf-linker --version
	"$clang" --version | head -n 1
	"$objdump" --version | grep -i 'llvm version'
} >"$out/tools.txt"

# vmlinux.h describes the build-time types only; the loader relocates the
# object against the target kernel's BTF (ADR-0009: never committed).
"$bpftool" btf dump file "$btf" format c >"$out/vmlinux.h"
"$clang" -target bpfel -O2 -g -emit-llvm \
	-I "$out" -I "$LIBBPF_INCLUDE" \
	-c "$root/crates/sensor-linux-ebpf/shim/exec_task.c" -o "$out/exec_task.bc"

# Separated by 0x1f so paths with spaces survive.
sep=$(printf '\037')
CARGO_ENCODED_RUSTFLAGS="-Cdebuginfo=2${sep}-Clink-arg=--btf${sep}-Clink-arg=$out/exec_task.bc" \
	cargo "+$EBPF_TOOLCHAIN" build --locked --release \
	-p antimalware-sensor-linux-ebpf --bin exec-spike \
	--target bpfel-unknown-none -Z build-std=core

"$objdump" -dr "$obj" >"$out/exec-spike.objdump"
grep 'CO-RE' "$out/exec-spike.objdump" >"$out/exec-spike.core.txt" || true
status=0
for field in 'task_struct::group_leader' 'task_struct::start_boottime' \
	'task_struct::real_parent' 'task_struct::tgid'; do
	if ! grep -q "$field" "$out/exec-spike.core.txt"; then
		printf 'ebpf-build: no CO-RE record for %s\n' "$field" >&2
		status=1
	fi
done
(cd "$(dirname "$obj")" && sha256sum "$(basename "$obj")") | tee "$out/exec-spike.sha256"
exit "$status"
