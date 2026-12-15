#!/bin/sh
# Build the P1.1.1 exec spike eBPF object and check its CO-RE relocations
# (ADR-0010). Builds nothing for the host and loads nothing into the kernel.
#
# Usage: sh scripts/ebpf-build.sh
#        sh scripts/ebpf-build.sh --check-listing <objdump -dr listing>
#
# Required environment:
#   LIBBPF_INCLUDE   directory holding bpf/bpf_helpers.h and bpf/bpf_core_read.h
# Optional environment:
#   EBPF_TOOLCHAIN   rustup toolchain with rust-src (nightly-2026-11-01: its
#                    LLVM major version must match bpf-linker's, see
#                    crates/sensor-linux-ebpf/README.md)
#   CLANG (clang), LLVM_OBJDUMP (llvm-objdump, LLVM 18 or later),
#   BPFTOOL (bpftool), VMLINUX_BTF (/sys/kernel/btf/vmlinux),
#   CARGO_TARGET_DIR (the per-worktree directory of AGENTS.md section 10;
#   absolute, and outside the repository after resolving ., .. and
#   symlinks), CARGO_HOME (~/.cargo).
# bpf-linker must be on PATH.
#
# Output, under $CARGO_TARGET_DIR: bpfel-unknown-none/release/exec-spike (the
# object), ebpf-shim/ (vmlinux.h, shim bitcode, objdump listing, CO-RE lines,
# tool versions, BTF source identity, SHA-256 of the object). Build paths are
# remapped in the debug info. Exit 0 only when the object has CO-RE records
# for all four field accesses of the shim (two reads through two task
# pointers) inside sched_process_exec and contains none of the local build
# paths. The LLVM versions of the nightly and bpf-linker must match; the
# script does not check it, as bpf-linker does not report its LLVM version.
set -eu

# check_core LISTING: prints the CO-RE lines of the sched_process_exec
# function in the tracepoint section of an `llvm-objdump -dr` listing;
# fails unless each of the four shim field accesses has its own record.
check_core() {
	core=$(awk '
		/^Disassembly of section / { sec = $4; sub(/:$/, "", sec); fn = ""; next }
		/^[0-9a-f]+ <[^>]+>:$/ { fn = $2; gsub(/[<>:]/, "", fn); next }
		sec == "tracepoint" && fn == "sched_process_exec" && /CO-RE/ { print }
	' "$1")
	printf '%s\n' "$core"
	ok=0
	for field in group_leader start_boottime real_parent tgid; do
		if ! printf '%s\n' "$core" |
			grep -q -E "CO-RE <byte_off> \[[0-9]+\] struct task_struct::$field \("; then
			printf 'ebpf-build: no CO-RE record for task_struct::%s in sched_process_exec\n' \
				"$field" >&2
			ok=1
		fi
	done
	return "$ok"
}

# --check-listing LISTING: only run the relocation check on a saved listing.
if [ "${1-}" = --check-listing ]; then
	[ $# -eq 2 ] || {
		printf 'usage: sh scripts/ebpf-build.sh [--check-listing <objdump -dr listing>]\n' >&2
		exit 2
	}
	check_core "$2"
	exit
fi

toolchain=${EBPF_TOOLCHAIN:-nightly-2026-11-01}
: "${LIBBPF_INCLUDE:?set LIBBPF_INCLUDE to the directory holding bpf/bpf_helpers.h}"
clang=${CLANG:-clang}
objdump=${LLVM_OBJDUMP:-llvm-objdump}
bpftool=${BPFTOOL:-bpftool}
btf=${VMLINUX_BTF:-/sys/kernel/btf/vmlinux}

root=$(git rev-parse --show-toplevel)
cd "$root"
target_dir=${CARGO_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/antimalware/target/$(basename "$root")}
case $target_dir in
/*) ;;
*)
	printf 'ebpf-build: CARGO_TARGET_DIR must be an absolute path\n' >&2
	exit 2
	;;
esac
# Resolved before anything is created: ., .. and symlinks cannot lead the
# output back into the repository.
target_dir=$(realpath -m -- "$target_dir")
real_root=$(realpath -- "$root")
case $target_dir/ in
"$real_root"/* | "$root"/*)
	printf 'ebpf-build: CARGO_TARGET_DIR must be outside the repository\n' >&2
	exit 2
	;;
esac
export CARGO_TARGET_DIR="$target_dir"
cargo_home=${CARGO_HOME:-$HOME/.cargo}
sysroot=$(rustc "+$toolchain" --print sysroot)
out=$target_dir/ebpf-shim
obj=$target_dir/bpfel-unknown-none/release/exec-spike
mkdir -p "$out"

{
	printf 'toolchain: %s\n' "$toolchain"
	rustc "+$toolchain" -vV | grep -E '^(release|commit-hash|LLVM version):'
	bpf-linker --version
	"$clang" --version | head -n 1
	"$objdump" --version | grep -i 'llvm version'
	"$bpftool" version | head -n 2
	printf 'btf: %s ' "$(basename "$btf")"
	sha256sum <"$btf" | cut -d' ' -f1
} >"$out/tools.txt"

# vmlinux.h describes the build-time types only; the loader relocates the
# object against the target kernel's BTF (ADR-0009: never committed).
"$bpftool" btf dump file "$btf" format c >"$out/vmlinux.h"
"$clang" -target bpfel -O2 -g -emit-llvm \
	-fdebug-prefix-map="$root"=/src -fdebug-prefix-map="$out"=/build \
	-I "$out" -I "$LIBBPF_INCLUDE" \
	-c crates/sensor-linux-ebpf/shim/exec_task.c -o "$out/exec_task.bc"

# Separated by 0x1f so paths with spaces survive.
s=$(printf '\037')
CARGO_ENCODED_RUSTFLAGS="-Cdebuginfo=2$s-Clink-arg=--btf$s-Clink-arg=$out/exec_task.bc\
$s--remap-path-prefix=$root=/src$s--remap-path-prefix=$cargo_home=/cargo\
$s--remap-path-prefix=$sysroot=/rustc$s--remap-path-prefix=$target_dir=/target" \
	cargo "+$toolchain" build --locked --release \
	-p antimalware-sensor-linux-ebpf --bin exec-spike \
	--target bpfel-unknown-none -Z build-std=core

"$objdump" -dr "$obj" >"$out/exec-spike.objdump"
status=0
check_core "$out/exec-spike.objdump" >"$out/exec-spike.core.txt" || status=1
for path in "$HOME" "$root" "$target_dir" "$cargo_home" "$sysroot"; do
	if grep -a -q -F "$path" "$obj"; then
		printf 'ebpf-build: the object contains a local build path\n' >&2
		status=1
	fi
done
(cd "$(dirname "$obj")" && sha256sum "$(basename "$obj")") | tee "$out/exec-spike.sha256"
exit "$status"
