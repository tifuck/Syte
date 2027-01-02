#!/bin/sh
# Exercise ebpf-object-check.sh on small BPF objects compiled here with
# clang (BPF target), shaped like exec-sensor: one complete object, then
# one defect each. Nothing is loaded. Needs clang and GNU readelf.
# Run from the repository root: sh scripts/tests/ebpf-object-check-test.sh
set -eu

clang=${CLANG:-clang}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

cat >"$tmp/object.c" <<'EOF'
struct map_def {
	unsigned int type, key_size, value_size, max_entries, flags, id, pinning;
};
#define MAP_FLAGS(name, type, key, value, max, flags) \
	__attribute__((section("maps"), used)) struct map_def name = \
		{ type, key, value, max, flags, 0, 0 };
#define MAP(name, type, key, value, max) MAP_FLAGS(name, type, key, value, max, 0)
#ifndef RING_TYPE
#define RING_TYPE 27
#endif
MAP(EXEC_RECORDS, RING_TYPE, 0, 0, 4194304)
MAP(EXEC_RECORD_DROPS, 6, 4, 8, 2)
MAP(LIFECYCLE_COUNTS, 6, 4, 8, 4)
MAP(CONNECT_COUNTS, 6, 4, 8, 3)
#ifndef NO_FLOW_RING
MAP(FLOW_EVENTS, 27, 0, 0, 1048576)
#endif
#ifndef FLOW_LEN
#define FLOW_LEN 3
#endif
MAP(FLOW_COUNTS, 6, 4, 8, FLOW_LEN)
#ifndef STATE_TYPE
#define STATE_TYPE 9
#endif
#ifndef STATE_FLAGS
#define STATE_FLAGS 16
#endif
MAP_FLAGS(FLOW_STATE, STATE_TYPE, 8, 72, 16384, STATE_FLAGS)
MAP(TCP_POLICY, 2, 4, 4, 1)
MAP(TCP_SERIAL, 6, 4, 8, 1)
#ifndef TCP_TYPE
#define TCP_TYPE 1
#endif
#ifndef TCP_FLAGS
#define TCP_FLAGS 16
#endif
MAP_FLAGS(TCP_STATE, TCP_TYPE, 8, 128, 16384, TCP_FLAGS)
#ifndef NO_TCP_BUSY
MAP_FLAGS(TCP_BUSY, 1, 8, 8, 4096, 16)
#endif
MAP(TCP_SAMPLE, 6, 4, 8, 256)
#ifndef NO_TCP_BUDGET
MAP(TCP_BUDGET, 6, 4, 8, 1)
#endif
MAP(TCP_EVENTS, 27, 0, 0, 1048576)
MAP(TCP_COUNTS, 6, 4, 8, 9)
#ifndef UDP_LEN
#define UDP_LEN 4
#endif
MAP(UDP_COUNTS, 6, 4, 8, UDP_LEN)
#ifndef NO_UDP_RING
MAP(UDP_EVENTS, 27, 0, 0, 262144)
#endif
#ifndef NO_UDP_POLICY
MAP(UDP_POLICY, 2, 4, 4, 1)
#endif
#ifndef NO_RAW_POLICY
MAP(RAW_POLICY, 2, 4, 4, 2)
#endif
#ifndef RAW_SIZE
#define RAW_SIZE 65536
#endif
MAP(RAW_EVENTS, 27, 0, 0, RAW_SIZE)
MAP(RAW_COUNTS, 6, 4, 8, 2)
#ifndef NO_SCRATCH
MAP(EXEC_SCRATCH, 6, 4, 12744, 1)
#endif
#ifndef LICENSE_TEXT
#define LICENSE_TEXT "Dual MIT/GPL"
#endif
__attribute__((section("license"), used)) char LICENSE[] = LICENSE_TEXT;

#ifdef NO_CORE
struct task { int tgid; int pid; };
#else
struct task { int tgid; int pid; } __attribute__((preserve_access_index));
#endif
#ifndef NO_RAW_OPEN
__attribute__((section("fexit/__sys_socket"), used))
int raw_open(struct task *t) { return t->tgid; }
#endif
__attribute__((section("fexit/__dev_set_promiscuity"), used))
int raw_promisc(struct task *t) { return t->tgid; }
#ifndef FORK_SECTION
#define FORK_SECTION "raw_tp/sched_process_fork"
#endif
__attribute__((section("tracepoint"), used))
int sched_process_exec(struct task *t) { return t->tgid; }
__attribute__((section(FORK_SECTION), used))
int sched_process_fork(struct task *t) { return t->pid; }
__attribute__((section("tracepoint/sched/sched_process_exit"), used))
int sched_process_exit(struct task *t) { return t->tgid; }
#ifndef NO_CONNECT
__attribute__((section("raw_tp/inet_sock_set_state"), used))
int inet_sock_set_state(struct task *t) {
#ifdef CMPXCHG
	return __sync_val_compare_and_swap((long long *)t, 1, 2);
#elif defined(FETCH_ADD)
	return __sync_fetch_and_add(&t->tgid, 1);
#else
	/* Match the sensor's plain add; clang can retain FETCH even if unused. */
	__asm__ volatile ("lock *(u64 *)(%0 + 0) += %1" : : "r"(t), "r"(1ULL) : "memory");
	return t->tgid;
#endif
}
#endif
__attribute__((section("raw_tp"), used))
int tcp_state(struct task *t) { return t->tgid; }
__attribute__((section("fexit/inet_listen"), used))
int tcp_listen_ok(struct task *t) { return t->tgid; }
#ifndef NO_ACCEPT
__attribute__((section("fexit/inet_accept"), used))
int tcp_accept_ok(struct task *t) { return t->tgid; }
#endif
__attribute__((section("fexit/tcp_sendmsg"), used))
int tcp_sent(struct task *t) { return t->tgid; }
__attribute__((section("fexit/tcp_recvmsg"), used))
int tcp_received(struct task *t) { return t->tgid; }
__attribute__((section("fexit/inet_create"), used))
int udp4_open(struct task *t) { return t->tgid; }
__attribute__((section("fexit/inet_bind"), used))
int udp4_bind(struct task *t) { return t->tgid; }
__attribute__((section("fexit/inet_sendmsg"), used))
int udp4_send(struct task *t) { return t->tgid; }
#ifndef NO_UDP_RECV
__attribute__((section("fexit/inet_recvmsg"), used))
int udp4_recv(struct task *t) { return t->tgid; }
#endif
__attribute__((section("fentry/inet_release"), used))
int udp4_release(struct task *t) { return t->tgid; }
__attribute__((section("fexit/inet6_create"), used))
int udp6_open(struct task *t) { return t->tgid; }
__attribute__((section("fexit/inet6_bind"), used))
int udp6_bind(struct task *t) { return t->tgid; }
__attribute__((section("fexit/inet6_sendmsg"), used))
int udp6_send(struct task *t) { return t->tgid; }
__attribute__((section("fexit/inet6_recvmsg"), used))
int udp6_recv(struct task *t) { return t->tgid; }
#ifndef RELEASE_SECTION
#define RELEASE_SECTION "fentry/inet6_release"
#endif
__attribute__((section(RELEASE_SECTION), used))
int udp6_release(struct task *t) { return t->tgid; }
EOF

failures=0
# check NAME EXPECTED_STATUS EXPECTED_ERROR CLANG_FLAGS...: build the object
# with the flags, run the check and compare its status and first error line.
check() {
	name=$1 want=$2 error=$3
	shift 3
	"$clang" -target bpfel -O2 -c "$@" -o "$tmp/$name.o" "$tmp/object.c"
	got=0
	sh scripts/ebpf-object-check.sh "$tmp/$name.o" >/dev/null 2>"$tmp/error" || got=$?
	if [ "$got" -ne "$want" ] ||
		{ [ -n "$error" ] && ! grep -Fxq -- "ebpf-object-check: $error" "$tmp/error"; }; then
		printf 'FAIL: %s (exit %s)\n' "$name" "$got" >&2
		cat "$tmp/error" >&2
		failures=$((failures + 1))
	else
		printf 'PASS: %s\n' "$name"
	fi
}

check complete 0 '' -g
check cmpxchg 1 'unsupported atomic for arm64 kernel floor in raw_tp/inet_sock_set_state' -g -mcpu=v3 -DCMPXCHG
check fetch-add 1 'unsupported atomic for arm64 kernel floor in raw_tp/inet_sock_set_state' -g -mcpu=v3 -DFETCH_ADD
check ring-as-array 1 'map EXEC_RECORDS: type 6 key 0 value 0, expected 27 0 0' -g -DRING_TYPE=6
check no-flow-ring 1 'no 28-byte map definition FLOW_EVENTS in section maps' -g -DNO_FLOW_RING
check short-counts 1 'map FLOW_COUNTS: expected max 3 flags 0 and no pinning' -g -DFLOW_LEN=2
check non-lru 1 'map FLOW_STATE: type 1 key 8 value 72, expected 9 8 72' -g -DSTATE_TYPE=1
check readable-state 1 'map FLOW_STATE: expected max 16384 flags 16 and no pinning' -g -DSTATE_FLAGS=0
# Adding BPF_F_NO_COMMON_LRU (2) would partition eviction by CPU.
check split-lru 1 'map FLOW_STATE: expected max 16384 flags 16 and no pinning' -g -DSTATE_FLAGS=18
check tcp-lru 1 'map TCP_STATE: type 9 key 8 value 128, expected 1 8 128' -g -DTCP_TYPE=9
check tcp-readable 1 'map TCP_STATE: expected max 16384 flags 16 and no pinning' -g -DTCP_FLAGS=1
check tcp-preallocated-readable 1 'map TCP_STATE: expected max 16384 flags 16 and no pinning' -g -DTCP_FLAGS=0
check tcp-no-prealloc 1 'map TCP_STATE: expected max 16384 flags 16 and no pinning' -g -DTCP_FLAGS=17
check tcp-no-busy 1 'no 28-byte map definition TCP_BUSY in section maps' -g -DNO_TCP_BUSY
check tcp-no-budget 1 'no 28-byte map definition TCP_BUDGET in section maps' -g -DNO_TCP_BUDGET
check tcp-no-accept 1 'no program tcp_accept_ok in section fexit/inet_accept' -g -DNO_ACCEPT
check udp-no-ring 1 'no 28-byte map definition UDP_EVENTS in section maps' -g -DNO_UDP_RING
check udp-no-policy 1 'no 28-byte map definition UDP_POLICY in section maps' -g -DNO_UDP_POLICY
check udp-short-counts 1 'map UDP_COUNTS: expected max 4 flags 0 and no pinning' -g -DUDP_LEN=3
check udp-no-recv 1 'no program udp4_recv in section fexit/inet_recvmsg' -g -DNO_UDP_RECV
check udp-release-at-exit 1 'no program udp6_release in section fentry/inet6_release' -g -DRELEASE_SECTION='"fexit/inet6_release"'
check raw-no-open 1 'no program raw_open in section fexit/__sys_socket' -g -DNO_RAW_OPEN
check raw-no-policy 1 'no 28-byte map definition RAW_POLICY in section maps' -g -DNO_RAW_POLICY
check raw-short-ring 1 'map RAW_EVENTS: expected max 65536 flags 0 and no pinning' -g -DRAW_SIZE=32768
check no-scratch 1 'no 28-byte map definition EXEC_SCRATCH in section maps' -g -DNO_SCRATCH
check fork-as-tracepoint 1 'no program sched_process_fork in section raw_tp/sched_process_fork' \
	-g -DFORK_SECTION='"tracepoint/sched/sched_process_fork"'
check no-connect 1 'no program inet_sock_set_state in section raw_tp/inet_sock_set_state' \
	-g -DNO_CONNECT
check license 1 "license is not 'Dual MIT/GPL'" -g -DLICENSE_TEXT='"GPL"'
check no-core 1 '.BTF.ext has no CO-RE relocation records' -g -DNO_CORE
check no-btf 1 'missing or truncated .BTF section'

printf 'not an object\n' >"$tmp/text"
got=0
sh scripts/ebpf-object-check.sh "$tmp/text" >/dev/null 2>&1 || got=$?
if [ "$got" -eq 1 ]; then echo 'PASS: not an ELF'; else
	echo "FAIL: not an ELF (exit $got)" >&2
	failures=$((failures + 1))
fi
got=0
sh scripts/ebpf-object-check.sh >/dev/null 2>&1 || got=$?
if [ "$got" -eq 2 ]; then echo 'PASS: usage'; else
	echo "FAIL: usage (exit $got)" >&2
	failures=$((failures + 1))
fi

[ "$failures" -eq 0 ]
