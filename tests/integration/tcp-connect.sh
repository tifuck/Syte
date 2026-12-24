#!/bin/sh
# P2.2.1: outbound TCP connects as net.connect events, over loopback only.
# Loads eBPF as root in a disposable VM only. Needs python3 in the guest.
#
#   sh scripts/vm-test.sh --timeout 180 rocky9 "$B/syte-agent" "$B/syte-ctl" \
#       tests/integration/tcp-connect.sh tests/integration/exec-sensor-lib.sh \
#       -- sh tcp-connect.sh --in-disposable-vm "$SHA"
#
# B holds the release agent (feature require-exec-sensor) and ctl, SHA is the
# digest of its embedded object. Checks:
#  1. One client process connects over IPv4, over IPv6, to an IPv4 peer from
#     an IPv6 socket, from a second thread, without blocking, and to a
#     closed port. Each gives exactly one outbound net.connect event, in
#     order, with the client's process key (compared with /proc) and the
#     peer; UDP and the accepting side give none. The refused connect shows
#     that an event means an attempt, not a success.
#  2. With the reader stopped, more connects than fit are refused at the
#     connect share of the ring and counted; process records are not lost.
set -u

usage() {
	echo 'usage: sh tcp-connect.sh --in-disposable-vm <embedded object sha256>' >&2
	exit 2
}
fail() { echo "FAIL $*" >&2; exit 1; }
[ "${1-}" = --in-disposable-vm ] && [ $# -eq 2 ] || usage
SHA=$2
[ "${#SHA}" -eq 64 ] || usage
case $SHA in *[!0-9a-f]*) usage ;; esac
[ "$(id -u)" = 0 ] || fail 'not root'
systemd-detect-virt --quiet --vm || fail 'disposable VM required'
[ -r /sys/kernel/btf/vmlinux ] || fail 'kernel BTF unreadable'
[ "$(getconf CLK_TCK)" = 100 ] || fail 'expected 10 ms process ticks'
command -v python3 >/dev/null || fail 'missing python3'
# shellcheck source=tests/integration/exec-sensor-lib.sh
. ./exec-sensor-lib.sh

umask 077
W=$(mktemp -d /tmp/tcp-connect.XXXXXX) || exit 1
agent=
cleanup() {
	# A stopped agent cannot handle SIGTERM.
	[ -z "$agent" ] || kill -CONT "$agent" 2>/dev/null
	stop_all 8
	tail -n 20 "$W/agent.log" 2>/dev/null
	if [ -s "$W/tail.err" ]; then head -c 2048 "$W/tail.err" >&2; fi
	rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
uname -r
sha256sum syte-agent syte-ctl || exit 1
mkdir "$W/state" "$W/rules.d" || exit 1
cat >"$W/agent.toml" <<EOF || exit 1
[agent]
state_dir = "$W/state"
log_level = "info"

[control]
socket_path = "$W/ctl.sock"

[response]
mode = "audit"

[rules]
packaged_dir = "$W/no-pack"
local_dir = "$W/rules.d"
EOF

# Prints its process key, then one expected peer per line, in order.
cat >"$W/client.py" <<'EOF' || exit 1
import os, socket, threading

def peer(host, port):
    print(f'[{host}]:{port}' if ':' in host else f'{host}:{port}')

def listener(family, host):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.bind((host, 0))
    s.listen()
    return s, s.getsockname()[1]

def connect(family, host, port):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(5)
        return s.connect_ex((host, port))

with open('/proc/self/stat') as f:
    ticks = int(f.read().rsplit(') ', 1)[1].split()[19])
print(os.getpid(), ticks * 10_000_000)
four, port4 = listener(socket.AF_INET, '127.0.0.1')
six, port6 = listener(socket.AF_INET6, '::1')

assert connect(socket.AF_INET, '127.0.0.1', port4) == 0
peer('127.0.0.1', port4)
four.accept()[0].close()
assert connect(socket.AF_INET6, '::1', port6) == 0
peer('::1', port6)
assert connect(socket.AF_INET6, '::ffff:127.0.0.1', port4) == 0
peer('127.0.0.1', port4)

worker = threading.Thread(target=connect, args=(socket.AF_INET, '127.0.0.2', port6))
worker.start()
worker.join()
peer('127.0.0.2', port6)

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
    udp.connect(('127.0.0.1', port4))
    udp.send(b'x')

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.setblocking(False)
    s.connect_ex(('127.0.0.1', port4))
    peer('127.0.0.1', port4)

four.close()
assert connect(socket.AF_INET, '127.0.0.1', port4) != 0
peer('127.0.0.1', port4)
EOF

# compare EVENTS REPORT: the net.connect events of the reported process are
# the reported peers. Exit 0 equal, 1 different.
cat >"$W/compare.py" <<'EOF' || exit 1
import json, sys

def bodies(v):
    if isinstance(v, dict):
        if v.get('kind') == 'net.connect' and 'payload' in v:
            yield v
        else:
            for x in v.values():
                yield from bodies(x)

with open(sys.argv[2]) as f:
    head, *peers = f.read().splitlines()
pid, start = head.split()
got = []
with open(sys.argv[1]) as f:
    for line in f:
        if not line.endswith('\n'):
            break
        for body in bodies(json.loads(line)):
            key = body['proc']['key']
            if key['pid'] == int(pid):
                got.append((key['start_ns'], body['payload']))
want = [(start, {'protocol': 'tcp', 'direction': 'outbound', 'remote': p}) for p in peers]
if got != want:
    print('expected', want, 'got', got)
    sys.exit(1)
EOF

wait_for() {
	n=40
	until "$@"; do
		n=$((n - 1))
		[ "$n" -gt 0 ] || fail "timeout: $*"
		sleep 0.25
	done
}
status() { timeout -k 1 3 ./syte-ctl --socket "$W/ctl.sock" status >"$W/status" || fail 'ctl status'; }
value() { awk -v name="$1" '$1 == name { print $2 }' "$W/status"; }
expect() {
	actual=$(value "$1")
	[ "$actual" = "$2" ] || fail "$1 expected $2, got '$actual'"
}
attached() {
	status
	process_status "$W/status" >/dev/null && [ "$(value sensor.process.connect.attached)" = 1 ]
}
subscribed() { status; [ "$(value control.subscribers)" = 1 ]; }
no_connect_loss() {
	for name in attach_failed lost.ring lost.unreadable records.malformed; do
		expect "sensor.process.connect.$name" 0
	done
}

: >"$W/agent.log"
./syte-agent --config "$W/agent.toml" >"$W/agent.log" 2>&1 &
agent=$!
track "$agent"
wait_for grep -qF 'agent ready' "$W/agent.log"
grep -qF "process sensor: exec-sensor object sha256 $SHA" "$W/agent.log" || fail 'wrong embedded object'
wait_for attached
no_connect_loss
echo "PASS object $SHA, exec, fork, exit and connect attached"

./syte-ctl --socket "$W/ctl.sock" events tail --kind net.connect --json >"$W/events" 2>"$W/tail.err" &
stream=$!
track "$stream"
wait_for subscribed
python3 "$W/client.py" >"$W/report" || fail 'client'
matches() { python3 "$W/compare.py" "$W/events" "$W/report" >"$W/diff"; }
n=40
until matches; do
	n=$((n - 1))
	[ "$n" -gt 0 ] || { cat "$W/diff"; fail 'wrong net.connect events'; }
	sleep 0.25
done
# Nothing may follow; kernel counters are sampled once a second.
sleep 2
matches || { cat "$W/diff"; fail 'extra net.connect events'; }
status
no_connect_loss
process_status "$W/status" || fail 'coverage or losses'
cat "$W/report"
echo 'PASS six connects (IPv4, IPv6, mapped, thread, nonblocking, refused), right key and peer, no other'
kill -TERM "$stream" || fail 'stream ended early'
reap "$stream" 5
[ ! -s "$W/tail.err" ] || fail 'events tail stderr'

# 2 MiB hold about 37450 connect records of 56 bytes.
kill -STOP "$agent" || fail 'agent ended early'
flood=$(python3 -c '
import socket
closed = socket.socket()
closed.bind(("127.0.0.1", 0))
for _ in range(45000):
    with socket.socket() as s:
        s.connect_ex(closed.getsockname())
print(45000)') || fail 'flood client'
i=0
while [ "$i" -lt 50 ]; do
	/bin/true
	i=$((i + 1))
done
before=$(value sensor.process.exit.records.accepted)
kill -CONT "$agent" || fail 'agent ended early'
drained() {
	status
	[ "$(value sensor.process.connect.lost.ring)" -gt 0 ] &&
		[ $(($(value sensor.process.connect.records.accepted) + $(value sensor.process.connect.lost.ring))) -ge "$flood" ]
}
wait_for drained
sleep 2
status
grep -E 'sensor\.process\.(connect\.|.*lost)|^ *process ' "$W/status"
for name in lost.ring fork.lost.ring exit.lost.ring lost.assembly connect.lost.unreadable count_read_failed; do
	expect "sensor.process.$name" 0
done
[ "$(value sensor.process.exit.records.accepted)" -ge $((before + 50)) ] || fail 'process records missing'
echo "PASS $flood connects with a stopped reader: excess counted, no process record lost"
kill -TERM "$agent" || fail 'agent ended early'
wait_for done_or_zombie "$agent"
wait "$agent" || fail 'agent exit status'
untrack "$agent"
agent=
