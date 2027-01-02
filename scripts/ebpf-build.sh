#!/bin/sh
# Build the eBPF objects and check their CO-RE relocations (ADR-0010): the
# P1.1.1 exec spike and the P1.3.1 exec sensor, which also holds the P1.3.2
# fork and exit programs, the P2.2.1 connect program and optional TCP/UDP
# programs. Builds nothing for the host and loads nothing into the kernel.
#
# Usage: sh scripts/ebpf-build.sh [exec-spike | exec-sensor]
#        sh scripts/ebpf-build.sh --check-listing <objdump -dr listing>
#        sh scripts/ebpf-build.sh --check-sensor-listing <objdump -dr listing>
#
# Required environment:
#   LIBBPF_INCLUDE   directory holding bpf/bpf_helpers.h and bpf/bpf_core_read.h
# Optional environment:
#   EBPF_TOOLCHAIN   rustup toolchain with rust-src (nightly-2026-11-01: its
#                    LLVM major version must match bpf-linker's, see
#                    crates/sensor-linux-ebpf/README.md)
#   CLANG (clang), LLVM_OBJDUMP (llvm-objdump, LLVM 18 or later),
#   BPFTOOL (bpftool), READELF (readelf, GNU binutils),
#   VMLINUX_BTF (/sys/kernel/btf/vmlinux),
#   CARGO_TARGET_DIR (the per-worktree directory of AGENTS.md section 10;
#   absolute, and outside the repository after resolving ., .. and
#   symlinks), CARGO_HOME (~/.cargo).
# bpf-linker must be on PATH.
#
# Output, under $CARGO_TARGET_DIR: bpfel-unknown-none/release/exec-spike and
# exec-sensor (the objects), ebpf-shim/ (vmlinux.h, shim bitcode, objdump
# listings, CO-RE lines, tool versions, BTF source identity, SHA-256 of each
# object). Build paths are remapped in the debug info. Without an argument
# both objects are built; with one, only that one. Exit 0 only when each
# object built contains none of the local build paths, the spike has CO-RE
# records for all four field accesses of its shim inside sched_process_exec,
# and the sensor object has a CO-RE record for each field in SENSOR_FIELDS
# inside sched_process_exec, for each field in FORK_FIELDS inside
# sched_process_fork, for each field in EXIT_FIELDS inside
# sched_process_exit, and for each field in CONNECT_FIELDS inside
# inet_sock_set_state, for TCP/UDP fields in their named programs, and
# scripts/ebpf-object-check.sh accepts the sensor
# object's programs, maps, license, BTF and CO-RE records. The CO-RE
# checks require inlined shim reads. The LLVM versions
# of the nightly and bpf-linker must match; the script does not check it,
# as bpf-linker does not report its LLVM version.
set -eu

# The CO-RE records each object must carry, as <struct>::<member>.
SPIKE_FIELDS="task_struct::group_leader task_struct::start_boottime
task_struct::real_parent task_struct::tgid"
# The sensor's shim (shim/exec_record.c): one representative member per
# read path. A member inside an anonymous struct or union is printed as
# <struct>::<anon N>.<member>; check_core accepts that form.
SENSOR_FIELDS="trace_event_raw_sched_process_exec::__data_loc_filename
task_struct::group_leader task_struct::start_boottime
task_struct::real_parent task_struct::tgid task_struct::real_cred
task_struct::mm task_struct::signal task_struct::files
cred::uid cred::euid cred::fsgid cred::cap_effective cred::cap_ambient
mm_struct::exe_file mm_struct::arg_start mm_struct::arg_end
file::f_inode file::private_data inode::i_ino inode::i_sb inode::i_mode
inode::i_rdev inode::__i_nlink super_block::s_dev super_block::s_magic
btrfs_inode___am::root btrfs_inode___am::vfs_inode btrfs_root___am::anon_dev signal_struct::pids signal_struct::tty
pid::numbers tty_struct::driver tty_struct::index tty_driver::major
tty_driver::minor_start files_struct::fdt fdtable::fd fdtable::max_fds
socket::sk sock::__sk_common"
# The fork and exit programs in the same object (P1.3.2).
FORK_FIELDS="task_struct::pid task_struct::tgid task_struct::group_leader
task_struct::start_boottime task_struct::real_parent"
EXIT_FIELDS="task_struct::signal task_struct::exit_code
task_struct::exit_state task_struct::group_leader task_struct::start_boottime
signal_struct::live signal_struct::group_exit_code signal_struct::flags"
# The outbound TCP connect program in the same object (P2.2.1).
CONNECT_FIELDS="sock::__sk_common.skc_family sock::__sk_common.skc_v6_daddr
sock::__sk_common.skc_num sock::__sk_common.skc_rcv_saddr sock::__sk_common.skc_v6_rcv_saddr
sock::__sk_common.skc_net.net net::ns.inum
sock::sk_protocol sock::sk_socket tcp_sock::bytes_sent tcp_sock::bytes_received
task_struct::flags task_struct::group_leader task_struct::start_boottime"
SOCKET_FIELDS="sock::__sk_common.skc_family sock::__sk_common.skc_num
sock::__sk_common.skc_net.net sock::sk_protocol net::ns.inum"
TCP_FIELDS="$SOCKET_FIELDS sock::__sk_common.skc_rcv_saddr sock::__sk_common.skc_daddr
sock::__sk_common.skc_v6_rcv_saddr sock::__sk_common.skc_v6_daddr
sock::__sk_common.skc_state sock::__sk_common.skc_dport sock::sk_socket"
UDP_FIELDS="$SOCKET_FIELDS socket::sk sock::sk_type"
UDP_MESSAGE="msghdr::msg_name msghdr::msg_namelen msghdr::msg_flags"
# The destination of a connected socket, used without a message address.
UDP_PEER="sock::__sk_common.skc_state sock::__sk_common.skc_dport"
CALLER="task_struct::flags task_struct::group_leader task_struct::start_boottime"
TCP_BYTES="tcp_sock::bytes_sent tcp_sock::bytes_received"

# check_core LISTING SCOPE FIELDS [SECTION]: print CO-RE records only from the
# expected program and section. Fail if a required field is missing, even
# if it occurs in a standalone shim: its name does not prove a call.
check_core() {
	core=$(awk -v scope="$2" -v target="${4-}" '
		/^Disassembly of section / { sec = $4; sub(/:$/, "", sec); fn = ""; next }
		/^[0-9a-f]+ <[^>]+>:$/ { fn = $2; gsub(/[<>:]/, "", fn); next }
		/CO-RE/ && (((scope == "program" || scope == "sensor") &&
				sec == "tracepoint" && fn == "sched_process_exec") ||
			(scope == "fork" && sec == "raw_tp/sched_process_fork" &&
				fn == "sched_process_fork") ||
			(scope == "exit" && sec == "tracepoint/sched/sched_process_exit" &&
				fn == "sched_process_exit") ||
			(scope == "connect" && sec == "raw_tp/inet_sock_set_state" &&
				fn == "inet_sock_set_state") ||
			(scope == fn && sec == target && target != "")) { print }
	' "$1")
	printf '%s\n' "$core"
	ok=0
	# shellcheck disable=SC2086 # FIELDS is a list split on purpose.
	for field in $3; do
		if ! printf '%s\n' "$core" | awk -v field="$field" '
			/CO-RE <byte_off> \[[0-9]+\] struct / {
				sub(/^.*CO-RE <byte_off> \[[0-9]+\] struct /, "")
				# Normalize nested anonymous unions for matching only.
				gsub(/<anon [0-9]+>\./, "")
				if (index($0, field) == 1 && substr($0, length(field)+1, 1) ~ /[ .[]/) found = 1
			}
			END {exit !found}'; then
			printf 'ebpf-build: no CO-RE record for %s (%s)\n' "$field" "$2" >&2
			ok=1
		fi
	done
	return "$ok"
}

# check_lifecycle_sensor LISTING: run all program-local checks.
check_lifecycle_sensor() {
	all=0
	check_core "$1" sensor "$SENSOR_FIELDS" || all=1
	check_core "$1" fork "$FORK_FIELDS" || all=1
	check_core "$1" exit "$EXIT_FIELDS" || all=1
	check_core "$1" connect "$CONNECT_FIELDS" || all=1
	check_core "$1" raw_open "$CALLER task_struct::nsproxy nsproxy::net_ns net::ns.inum" fexit/__sys_socket || all=1
	check_core "$1" raw_promisc "net_device::nd_net.net net::ns.inum net_device::promiscuity net_device::flags net_device::name" fexit/__dev_set_promiscuity || all=1
	check_core "$1" tcp_state "$TCP_FIELDS $CALLER $TCP_BYTES sock::sk_err" raw_tp || all=1
	check_core "$1" tcp_listen_ok "$TCP_FIELDS $CALLER socket::sk" fexit/inet_listen || all=1
	check_core "$1" tcp_accept_ok "$TCP_FIELDS $CALLER socket::sk" fexit/inet_accept || all=1
	check_core "$1" tcp_sent "$TCP_FIELDS $TCP_BYTES $CALLER socket::file" fexit/tcp_sendmsg || all=1
	check_core "$1" tcp_received "$TCP_FIELDS $TCP_BYTES $CALLER socket::file" fexit/tcp_recvmsg || all=1
	for family in 4 6; do
		case $family in
		4) prefix=inet addr=skc_rcv_saddr peer="sock::__sk_common.skc_daddr" ;;
		6)
			prefix=inet6 addr=skc_v6_rcv_saddr
			peer="sock::__sk_common.skc_v6_daddr sock::__sk_common.skc_bound_dev_if"
			;;
		esac
		base="$UDP_FIELDS sock::__sk_common.$addr"
		check_core "$1" "udp${family}_open" "$base $CALLER" "fexit/${prefix}_create" || all=1
		base="$base socket::file"
		check_core "$1" "udp${family}_release" "$base" "fentry/${prefix}_release" || all=1
		check_core "$1" "udp${family}_bind" "$base $CALLER" "fexit/${prefix}_bind" || all=1
		for op in send recv; do
			check_core "$1" "udp${family}_$op" "$base $CALLER $UDP_MESSAGE $UDP_PEER $peer" "fexit/${prefix}_${op}msg" || all=1
		done
	done
	return "$all"
}

# --check-listing LISTING, --check-sensor-listing LISTING: only run the
# relocation check of the spike or the sensor on a saved listing.
objects="exec-spike exec-sensor"
case ${1-} in
exec-spike | exec-sensor)
	[ $# -eq 1 ] || {
		printf 'usage: sh scripts/ebpf-build.sh [exec-spike|exec-sensor]\n' >&2
		exit 2
	}
	objects=$1
	;;
--check-listing | --check-sensor-listing)
	[ $# -eq 2 ] || {
		printf 'usage: sh scripts/ebpf-build.sh [--check-listing|--check-sensor-listing <listing>]\n' >&2
		exit 2
	}
	if [ "$1" = --check-listing ]; then
		check_core "$2" program "$SPIKE_FIELDS"
	else
		check_lifecycle_sensor "$2"
	fi
	exit
	;;
esac

toolchain=${EBPF_TOOLCHAIN:-nightly-2026-11-01}
: "${LIBBPF_INCLUDE:?set LIBBPF_INCLUDE to the directory holding bpf/bpf_helpers.h}"
clang=${CLANG:-clang}
objdump=${LLVM_OBJDUMP:-llvm-objdump}
bpftool=${BPFTOOL:-bpftool}
btf=${VMLINUX_BTF:-/sys/kernel/btf/vmlinux}

root=$(git rev-parse --show-toplevel)
cd "$root"
target_dir=${CARGO_TARGET_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/syte/target/$(basename "$root")}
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
release=$target_dir/bpfel-unknown-none/release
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
# build BIN SHIM: compiles shim/SHIM.c to bitcode and links it into the
# eBPF binary BIN.
build() {
	"$clang" -target bpfel -O2 -g -emit-llvm \
		-fdebug-prefix-map="$root"=/src -fdebug-prefix-map="$out"=/build \
		-I "$out" -I "$LIBBPF_INCLUDE" \
		-c "crates/sensor-linux-ebpf/shim/$2.c" -o "$out/$2.bc"
	# Cargo tracks linker arguments, not the contents of external bitcode.
	# A shim-only change must relink the production object too.
	shim_hash=$(sha256sum <"$out/$2.bc" | cut -d' ' -f1)
	# Separated by 0x1f so paths with spaces survive.
	s=$(printf '\037')
	CARGO_ENCODED_RUSTFLAGS="-Cdebuginfo=2$s-Clink-arg=--btf$s-Clink-arg=$out/$2.bc$s-Cmetadata=$shim_hash\
$s--remap-path-prefix=$root=/src$s--remap-path-prefix=$cargo_home=/cargo\
$s--remap-path-prefix=$sysroot=/rustc$s--remap-path-prefix=$target_dir=/target" \
		cargo "+$toolchain" build --locked --release \
		-p syte-sensor-linux-ebpf --bin "$1" \
		--target bpfel-unknown-none -Z build-std=core
	"$objdump" -dr "$release/$1" >"$out/$1.objdump"
}

status=0
for name in $objects; do
	case $name in
	exec-spike)
		build exec-spike exec_task
		check_core "$out/exec-spike.objdump" program "$SPIKE_FIELDS" \
			>"$out/exec-spike.core.txt" || status=1
		;;
	exec-sensor)
		build exec-sensor exec_record
		check_lifecycle_sensor "$out/exec-sensor.objdump" \
			>"$out/exec-sensor.core.txt" || status=1
		sh scripts/ebpf-object-check.sh "$release/exec-sensor" || status=1
		;;
	esac
	obj=$release/$name
	for path in "$HOME" "$root" "$target_dir" "$cargo_home" "$sysroot"; do
		if grep -a -q -F "$path" "$obj"; then
			printf 'ebpf-build: %s contains a local build path\n' "$(basename "$obj")" >&2
			status=1
		fi
	done
	(cd "$release" && sha256sum "$(basename "$obj")") | tee "$out/$(basename "$obj").sha256"
done
exit "$status"
