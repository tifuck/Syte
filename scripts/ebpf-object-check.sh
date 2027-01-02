#!/bin/sh
# Check a linked exec-sensor object (P0.2.11) against what the loader in
# crates/sensor-linux/src/exec/sensor.rs needs, without loading it: a
# 64-bit little-endian relocatable BPF ELF; the programs sched_process_exec,
# sched_process_fork, sched_process_exit, inet_sock_set_state and optional
# TCP/UDP and raw network programs in their sections; the maps EXEC_RECORDS, EXEC_RECORD_DROPS,
# LIFECYCLE_COUNTS, CONNECT_COUNTS, FLOW_*, TCP_*, UDP_*, RAW_* and EXEC_SCRATCH with
# their types; the license; BTF; and CO-RE relocation records in .BTF.ext.
# Which fields each program relocates is ebpf-build.sh's listing check.
#
# Usage: sh scripts/ebpf-object-check.sh <exec-sensor object>
# Optional environment: READELF (readelf, GNU binutils).
# Exit status: 0 all checks pass, 1 a check failed (each printed), 2 usage.
set -eu

if [ $# -ne 1 ] || [ ! -f "$1" ]; then
	printf 'usage: sh scripts/ebpf-object-check.sh <exec-sensor object>\n' >&2
	exit 2
fi
obj=$1
readelf=${READELF:-readelf}

# The program name and its section, which sets the type aya loads it as.
PROGRAMS="sched_process_exec:tracepoint
sched_process_fork:raw_tp/sched_process_fork
sched_process_exit:tracepoint/sched/sched_process_exit
inet_sock_set_state:raw_tp/inet_sock_set_state
tcp_state:raw_tp
tcp_listen_ok:fexit/inet_listen
tcp_accept_ok:fexit/inet_accept
tcp_sent:fexit/tcp_sendmsg
tcp_received:fexit/tcp_recvmsg
raw_open:fexit/__sys_socket
raw_promisc:fexit/__dev_set_promiscuity
udp4_open:fexit/inet_create
udp4_bind:fexit/inet_bind
udp4_send:fexit/inet_sendmsg
udp4_recv:fexit/inet_recvmsg
udp4_release:fentry/inet_release
udp6_open:fexit/inet6_create
udp6_bind:fexit/inet6_bind
udp6_send:fexit/inet6_sendmsg
udp6_recv:fexit/inet6_recvmsg
udp6_release:fentry/inet6_release"
# The map name, type, key size and value size (- for any). aya's legacy map
# definition: seven little-endian u32 (type, key size, value size, max
# entries, flags, id, pinning). Types: 27 ring buffer, 6 per-CPU array,
# 9 LRU hash, 1 hash, 2 array.
MAPS="EXEC_RECORDS:27:0:0
EXEC_RECORD_DROPS:6:4:8
LIFECYCLE_COUNTS:6:4:8
CONNECT_COUNTS:6:4:8
FLOW_EVENTS:27:0:0
FLOW_COUNTS:6:4:8
FLOW_STATE:9:8:72
TCP_POLICY:2:4:4
TCP_SERIAL:6:4:8
TCP_STATE:1:8:128
TCP_BUSY:1:8:8
TCP_SAMPLE:6:4:8
TCP_BUDGET:6:4:8
TCP_EVENTS:27:0:0
TCP_COUNTS:6:4:8
UDP_POLICY:2:4:4
UDP_EVENTS:27:0:0
UDP_COUNTS:6:4:8
RAW_POLICY:2:4:4
RAW_EVENTS:27:0:0
RAW_COUNTS:6:4:8
EXEC_SCRATCH:6:4:-"
LICENSE='Dual MIT/GPL'

status=0
fail() {
	printf 'ebpf-object-check: %s\n' "$*" >&2
	status=1
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$readelf" -hSsW -- "$obj" >"$tmp/elf" || {
	fail "$obj: not an ELF object"
	exit 1
}

for want in 'Class: ELF64' "Data: 2's complement, little endian" \
	'Type: REL (Relocatable file)' 'Machine: Linux BPF'; do
	sed 's/^ *//; s/  */ /g' "$tmp/elf" | grep -Fxq -- "$want" ||
		fail "ELF header lacks '$want'"
done

# Section table rows as: index name type address offset size ...
sed -n 's/^ *\[ *\([0-9][0-9]*\)\] /\1 /p' "$tmp/elf" >"$tmp/sections"

# The arm64 JIT through Linux 5.17 only supports plain BPF_ADD (immediate
# zero) for STX | ATOMIC | W/DW (0xc3/0xdb). Include shared subprograms:
# even a disabled optional branch is compiled with its legacy entry point.
awk '$3 == "PROGBITS" && $8 ~ /X/ { print $2, $5, $6 }' "$tmp/sections" >"$tmp/code"
while read -r section_name off size; do
	od -A n -v -t u1 -w8 -j "$((0x$off))" -N "$((0x$size))" -- "$obj" >"$tmp/insns"
	if ! awk '($1 == 195 || $1 == 219) && ($5 + $6 + $7 + $8 != 0) { exit 1 }' "$tmp/insns"; then
		fail "unsupported atomic for arm64 kernel floor in $section_name"
	fi
done <"$tmp/code"

# symbol NAME: type, section name, value and size of global symbol NAME,
# and the file offset of its section.
symbol() {
	awk -v want="$1" '
		NR == FNR { if ($1 != 0) { sec[$1] = $2; off[$1] = $5 }; next }
		/^ *[0-9]+: / && $8 == want && $5 == "GLOBAL" && ($7 in sec) {
			print $4, sec[$7], $2, $3, off[$7]
		}
	' "$tmp/sections" "$tmp/elf"
}

# section NAME: file offset and size (hex) of section NAME.
section() {
	awk -v want="$1" '$1 != 0 && $2 == want { print $5, $6 }' "$tmp/sections"
}

# words OFFSET COUNT: COUNT bytes at OFFSET as little-endian u32 words.
words() {
	od -A n -t u1 -j "$1" -N "$2" -- "$obj" | awk '
		{ for (i = 1; i <= NF; i++) b[n++] = $i }
		END {
			for (i = 0; i + 3 < n; i += 4)
				printf "%d ", b[i] + 256 * (b[i + 1] + 256 * (b[i + 2] + 256 * b[i + 3]))
			print ""
		}'
}

for prog in $PROGRAMS; do
	name=${prog%%:*}
	# shellcheck disable=SC2046 # split into type, section, value, size, offset
	set -- $(symbol "$name")
	if [ "${1-}" != FUNC ] || [ "${2-}" != "${prog#*:}" ]; then
		fail "no program $name in section ${prog#*:}"
	fi
done

for map in $MAPS; do
	name=${map%%:*}
	spec=${map#*:}
	# shellcheck disable=SC2046 # split into type, section, value, size, offset
	set -- $(symbol "$name")
	if [ "${1-}" != OBJECT ] || [ "${2-}" != maps ] || [ "${4-}" != 28 ]; then
		fail "no 28-byte map definition $name in section maps"
		continue
	fi
	# shellcheck disable=SC2046 # split into the definition's words
	set -- $(words $((0x$5 + 0x$3)) 28)
	type=${spec%%:*}
	key=${spec#*:}
	key=${key%%:*}
	value=${spec##*:}
	if [ "${1-}" != "$type" ] || [ "${2-}" != "$key" ] ||
		{ [ "$value" != - ] && [ "${3-}" != "$value" ]; }; then
		fail "map $name: type ${1-?} key ${2-?} value ${3-?}, expected $type $key $value"
	fi
	case $name in
	FLOW_EVENTS | TCP_EVENTS) max=1048576 flags=0 ;;
	TCP_POLICY | TCP_SERIAL | TCP_BUDGET | UDP_POLICY) max=1 flags=0 ;;
	UDP_EVENTS) max=262144 flags=0 ;;
	UDP_COUNTS) max=4 flags=0 ;;
	RAW_POLICY | RAW_COUNTS) max=2 flags=0 ;;
	RAW_EVENTS) max=65536 flags=0 ;;
	TCP_SAMPLE) max=256 flags=0 ;;
	TCP_COUNTS) max=9 flags=0 ;;
	TCP_STATE) max=16384 flags=16 ;; # WRONLY, preallocated
	TCP_BUSY) max=4096 flags=16 ;;
	FLOW_COUNTS) max=3 flags=0 ;;
	FLOW_STATE) max=16384 flags=16 ;; # BPF_F_WRONLY: no userspace reads
	*) continue ;;
	esac
	if [ "${4-}" != "$max" ] || [ "${5-}" != "$flags" ] || [ "${7-}" != 0 ]; then
		fail "map $name: expected max $max flags $flags and no pinning"
	fi
done

# shellcheck disable=SC2046 # split into type, section, value, size, offset
set -- $(symbol LICENSE)
if [ "${1-}" = OBJECT ] && [ "${2-}" = license ]; then
	found=$(od -A n -c -j $((0x$5 + 0x$3)) -N "$4" -- "$obj")
	[ "$found" = "$(printf '%s\000' "$LICENSE" | od -A n -c)" ] ||
		fail "license is not '$LICENSE'"
else
	fail 'no LICENSE in section license'
fi

# BTF and BTF.ext start with magic 0xeB9F and version 1. A .BTF.ext header
# of 32 bytes or more ends with the CO-RE relocation offset and length.
for name in .BTF .BTF.ext; do
	# shellcheck disable=SC2046 # split into offset and size
	set -- $(section "$name")
	if [ $# -ne 2 ] || [ $((0x$2)) -lt 32 ]; then
		fail "missing or truncated $name section"
		continue
	fi
	# shellcheck disable=SC2046 # split into the header's words
	set -- $(words $((0x$1)) 32)
	[ "${1-}" = $((0x1eb9f)) ] || fail "$name: bad magic or version"
	if [ "$name" = .BTF.ext ] && { [ "${2-0}" -lt 32 ] || [ "${8-0}" -eq 0 ]; }; then
		fail '.BTF.ext has no CO-RE relocation records'
	fi
done

[ "$status" -ne 0 ] || printf 'ebpf-object-check: %s: OK\n' "$obj"
exit "$status"
