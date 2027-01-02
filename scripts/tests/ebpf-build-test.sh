#!/bin/sh
# Exercise the listing check without building or loading a BPF object.
# Run from the repository root: sh scripts/tests/ebpf-build-test.sh
set -eu

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# shellcheck disable=SC2154 # type is set by each call's prefix assignment
fields() {
	for member in "$@"; do
		printf '  0000000000000010: CO-RE <byte_off> [6] struct %s::%s (0:1)\n' "$type" "$member"
	done
}

{
	printf '%s\n' 'Disassembly of section tracepoint:' '0000000000000000 <sched_process_exec>:'
	type=trace_event_raw_sched_process_exec fields __data_loc_filename
	type=task_struct fields group_leader start_boottime real_parent tgid real_cred mm signal files
	type=cred fields uid euid fsgid cap_effective cap_ambient
	type=mm_struct fields '<anon 0>.exe_file' arg_start arg_end
	type='file' fields f_inode private_data
	type=inode fields i_ino i_sb i_mode i_rdev __i_nlink
	type=super_block fields s_dev s_magic
	type=btrfs_inode___am fields root vfs_inode
	type=btrfs_root___am fields anon_dev
	type=signal_struct fields pids tty
	type=pid fields numbers
	type=tty_struct fields driver index
	type=tty_driver fields major minor_start
	type=files_struct fields fdt
	type=fdtable fields fd max_fds
	type=socket fields sk
	type=sock fields __sk_common.skc_family
	printf '%s\n' 'Disassembly of section raw_tp/sched_process_fork:' '0000000000000000 <sched_process_fork>:'
	type=task_struct fields pid tgid group_leader start_boottime real_parent
	printf '%s\n' 'Disassembly of section tracepoint/sched/sched_process_exit:' '0000000000000000 <sched_process_exit>:'
	type=task_struct fields signal exit_code exit_state group_leader start_boottime
	type=signal_struct fields live.counter group_exit_code flags
	printf '%s\n' 'Disassembly of section raw_tp/inet_sock_set_state:' '0000000000000000 <inet_sock_set_state>:'
	type=sock fields __sk_common.skc_family __sk_common.skc_v6_daddr sk_protocol sk_socket __sk_common.skc_net.net
	type=sock fields __sk_common.skc_num __sk_common.skc_rcv_saddr __sk_common.skc_v6_rcv_saddr
	type=net fields ns.inum
	type=tcp_sock fields bytes_sent bytes_received
	type=task_struct fields flags group_leader start_boottime
	for hook in tcp_state:raw_tp tcp_listen_ok:fexit/inet_listen tcp_accept_ok:fexit/inet_accept \
		tcp_sent:fexit/tcp_sendmsg tcp_received:fexit/tcp_recvmsg; do
		printf '%s\n' "Disassembly of section ${hook#*:}:" "0000000000000000 <${hook%%:*}>:"
		type=sock fields __sk_common.skc_family '__sk_common.<anon 2>.<anon 1>.skc_num' __sk_common.skc_net.net \
			__sk_common.skc_rcv_saddr __sk_common.skc_v6_rcv_saddr __sk_common.skc_v6_daddr \
			__sk_common.skc_state __sk_common.skc_dport __sk_common.skc_daddr sk_protocol sk_socket
		type=net fields ns.inum
		case $hook in
		tcp_state:*)
			type=sock fields sk_err
			type=task_struct fields flags group_leader start_boottime
			type=tcp_sock fields bytes_sent bytes_received
			;;
		tcp_*_ok:*)
			type=task_struct fields flags group_leader start_boottime
			type=socket fields sk
			;;
		*)
			type=tcp_sock fields bytes_sent bytes_received
			type=task_struct fields flags group_leader start_boottime
			type=socket fields file
			;;
		esac
	done
	for f in 4 6; do
		case $f in
		4) prefix=inet local_ip=skc_rcv_saddr ;;
		6) prefix=inet6 local_ip=skc_v6_rcv_saddr ;;
		esac
		for hook in open:fexit/create bind:fexit/bind send:fexit/sendmsg recv:fexit/recvmsg release:fentry/release; do
			op=${hook%%:*}
			section=${hook#*:}
			printf '%s\n' "Disassembly of section ${section%/*}/${prefix}_${section#*/}:" "0000000000000000 <udp${f}_$op>:"
			type=sock fields __sk_common.skc_family __sk_common.skc_num __sk_common.skc_net.net \
				"__sk_common.$local_ip" sk_protocol sk_type
			type=net fields ns.inum
			type=socket fields sk
			if [ "$op" != open ]; then type=socket fields file; fi
			if [ "$op" != release ]; then type=task_struct fields flags group_leader start_boottime; fi
			case $op in
			send | recv)
				type=msghdr fields msg_name msg_namelen msg_flags
				type=sock fields __sk_common.skc_state __sk_common.skc_dport
				case $f in
				4) type=sock fields __sk_common.skc_daddr ;;
				6) type=sock fields __sk_common.skc_v6_daddr __sk_common.skc_bound_dev_if ;;
				esac
				;;
			esac
		done
	done
	printf '%s\n' 'Disassembly of section fexit/__sys_socket:' '0000000000000000 <raw_open>:'
	type=task_struct fields flags group_leader start_boottime nsproxy
	type=nsproxy fields net_ns
	type=net fields ns.inum
	printf '%s\n' 'Disassembly of section fexit/__dev_set_promiscuity:' '0000000000000000 <raw_promisc>:'
	type=net_device fields nd_net.net promiscuity flags name
	type=net fields ns.inum
	# A shared shim with the right field but no call from any program.
	printf '%s\n' 'Disassembly of section .text:' '0000000000000000 <am_exec_start>:'
	type=task_struct fields group_leader start_boottime
	type=nsproxy fields net_ns
	type=net_device fields promiscuity
} >"$tmp/full"

sh scripts/ebpf-build.sh --check-sensor-listing "$tmp/full" >/dev/null
for scope in sensor fork exit connect tcp_state tcp_listen_ok tcp_accept_ok tcp_sent tcp_received udp4_open udp6_bind udp4_recv udp6_send; do
	case $scope in
	sensor) program=sched_process_exec ;;
	connect) program=inet_sock_set_state ;;
	tcp_* | udp*) program=$scope ;;
	*) program=sched_process_$scope ;;
	esac
	awk -v name="<$program>:" '
		/^[0-9a-f]+ </ { omit = ($2 == name) }
		!omit || !/task_struct::start_boottime /
	' "$tmp/full" >"$tmp/missing"
	if sh scripts/ebpf-build.sh --check-sensor-listing "$tmp/missing" >/dev/null 2>"$tmp/error"; then
		echo "FAIL: $program borrowed a relocation" >&2
		exit 1
	fi
	grep -Fxq "ebpf-build: no CO-RE record for task_struct::start_boottime ($scope)" "$tmp/error"
done
for field in sock::sk_socket tcp_sock::bytes_sent tcp_sock::bytes_received sock::__sk_common.skc_num sock::__sk_common.skc_rcv_saddr sock::__sk_common.skc_v6_rcv_saddr; do
	grep -Fv "struct $field " "$tmp/full" >"$tmp/missing"
	if sh scripts/ebpf-build.sh --check-sensor-listing "$tmp/missing" >/dev/null 2>"$tmp/error"; then
		echo "FAIL: missing $field went unnoticed" >&2
		exit 1
	fi
	grep -Fxq "ebpf-build: no CO-RE record for $field (connect)" "$tmp/error"
done
for scope in connect tcp_state tcp_sent tcp_received udp6_release udp4_release; do
	program=$scope
	if [ "$scope" = connect ]; then program=inet_sock_set_state; fi
	awk -v name="<$program>:" '
		/^[0-9a-f]+ </ { omit = ($2 == name) }
		!omit || !/net::ns.inum /
	' "$tmp/full" >"$tmp/missing"
	if sh scripts/ebpf-build.sh --check-sensor-listing "$tmp/missing" >/dev/null 2>"$tmp/error"; then
		echo "FAIL: $scope borrowed a namespace read" >&2
		exit 1
	fi
	grep -Fxq "ebpf-build: no CO-RE record for net::ns.inum ($scope)" "$tmp/error"
done
for want in raw_open:nsproxy::net_ns raw_promisc:net_device::promiscuity; do
	scope=${want%%:*}
	field=${want#*:}
	awk -v name="<$scope>:" -v field="$field " '
		/^[0-9a-f]+ </ { omit = ($2 == name) }
		!omit || !index($0, field)
	' "$tmp/full" >"$tmp/missing"
	if sh scripts/ebpf-build.sh --check-sensor-listing "$tmp/missing" >/dev/null 2>"$tmp/error"; then
		echo "FAIL: $scope borrowed $field" >&2
		exit 1
	fi
	grep -Fxq "ebpf-build: no CO-RE record for $field ($scope)" "$tmp/error"
done
for scope in udp4_send udp6_recv; do
	awk -v name="<$scope>:" '
		/^[0-9a-f]+ </ { omit = ($2 == name) }
		!omit || !/msghdr::msg_name /
	' "$tmp/full" >"$tmp/missing"
	if sh scripts/ebpf-build.sh --check-sensor-listing "$tmp/missing" >/dev/null 2>"$tmp/error"; then
		echo "FAIL: $scope borrowed a peer read" >&2
		exit 1
	fi
	grep -Fxq "ebpf-build: no CO-RE record for msghdr::msg_name ($scope)" "$tmp/error"
done
for want in udp4_send:skc_state udp4_recv:skc_daddr udp6_send:skc_v6_daddr udp6_recv:skc_dport udp6_send:skc_bound_dev_if; do
	scope=${want%:*}
	field=__sk_common.${want#*:}
	awk -v name="<$scope>:" -v field="$field " '
		/^[0-9a-f]+ </ { omit = ($2 == name) }
		!omit || !index($0, "sock::" field)
	' "$tmp/full" >"$tmp/missing"
	if sh scripts/ebpf-build.sh --check-sensor-listing "$tmp/missing" >/dev/null 2>"$tmp/error"; then
		echo "FAIL: $scope borrowed a connected peer read" >&2
		exit 1
	fi
	grep -Fxq "ebpf-build: no CO-RE record for sock::$field ($scope)" "$tmp/error"
done
echo 'PASS: complete sensor listing, program-local, flow, TCP, UDP and raw fields'
